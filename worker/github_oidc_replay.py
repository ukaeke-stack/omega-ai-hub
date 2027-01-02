"""Atomic, single-node replay protection for verified GitHub Actions OIDC tokens.

Call only after JWT signature and exact workflow-identity policy validation.
SQLite is a local single-node primitive; multi-host production requires a
shared transactional database with equivalent unique constraints.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from worker.github_oidc_policy import VerifiedGitHubWorkflowIdentity


class GitHubOIDCReplayError(ValueError):
    """The verified OIDC identity is malformed, expired, or already consumed."""


@dataclass(frozen=True)
class ConsumedGitHubOIDCIdentity:
    token_id: str
    repository_id: str
    run_id: str
    run_attempt: str
    consumed_at: int


def consume_github_oidc_identity_once(
    connection: sqlite3.Connection,
    identity: VerifiedGitHubWorkflowIdentity,
    *,
    now: int,
) -> ConsumedGitHubOIDCIdentity:
    """Atomically consume one verified token and permanently fence one run attempt."""
    if not isinstance(connection, sqlite3.Connection):
        raise GitHubOIDCReplayError("A SQLite connection is required")
    if connection.in_transaction:
        raise GitHubOIDCReplayError("Replay consumption requires no active transaction")
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        raise GitHubOIDCReplayError("Current time must be a non-negative integer")
    fields = (
        identity.issuer, identity.audience, identity.repository_id,
        identity.run_id, identity.run_attempt, identity.token_id,
    )
    if any(not isinstance(value, str) or not value or value != value.strip() for value in fields):
        raise GitHubOIDCReplayError("Verified OIDC identity contains invalid replay fields")
    if (
        isinstance(identity.issued_at, bool) or not isinstance(identity.issued_at, int)
        or isinstance(identity.expires_at, bool) or not isinstance(identity.expires_at, int)
        or identity.issued_at < 0 or identity.expires_at <= identity.issued_at
        or identity.expires_at <= now or identity.issued_at > now
    ):
        raise GitHubOIDCReplayError("Verified OIDC identity is expired or has invalid timestamps")

    try:
        connection.execute("BEGIN IMMEDIATE")
        # Expired rows no longer provide replay value. The unique run-attempt key
        # remains protected until the token's expiry, including across processes.
        connection.execute(
            "DELETE FROM github_oidc_token_replays WHERE expires_at <= ?", (now,)
        )
        connection.execute(
            """INSERT INTO github_oidc_token_replays
               (token_id,issuer,audience,repository_id,run_id,run_attempt,
                issued_at,expires_at,consumed_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                identity.token_id, identity.issuer, identity.audience,
                identity.repository_id, identity.run_id, identity.run_attempt,
                identity.issued_at, identity.expires_at, now,
            ),
        )
        # Keep the run-attempt fence beyond the short token lifetime so a fresh
        # token from the same workflow attempt cannot mint a second bootstrap grant.
        connection.execute(
            """INSERT INTO github_oidc_run_attempts
               (issuer,audience,repository_id,run_id,run_attempt,consumed_at)
               VALUES (?,?,?,?,?,?)""",
            (
                identity.issuer, identity.audience, identity.repository_id,
                identity.run_id, identity.run_attempt, now,
            ),
        )
        connection.commit()
    except sqlite3.IntegrityError:
        connection.rollback()
        raise GitHubOIDCReplayError("OIDC token or workflow run attempt has already been consumed") from None
    except Exception:
        connection.rollback()
        raise
    return ConsumedGitHubOIDCIdentity(
        token_id=identity.token_id,
        repository_id=identity.repository_id,
        run_id=identity.run_id,
        run_attempt=identity.run_attempt,
        consumed_at=now,
    )
