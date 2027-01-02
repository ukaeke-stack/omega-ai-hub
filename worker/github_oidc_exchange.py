"""One-step GitHub Actions OIDC verification and replay consumption.

This is a local/single-node bootstrap primitive. It does not issue certificates,
authenticate mTLS, start a listener, or authorize job execution.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any, Mapping

from worker.github_oidc_jwt import verify_and_validate_github_oidc_token
from worker.github_oidc_policy import GitHubOIDCTrustPolicy
from worker.github_oidc_replay import (
    ConsumedGitHubOIDCIdentity,
    consume_github_oidc_identity_once,
)


@dataclass(frozen=True)
class ConsumedGitHubOIDCGrant:
    identity: Any
    replay_record: ConsumedGitHubOIDCIdentity


def verify_and_consume_github_oidc_token(
    token: str,
    jwks: Mapping[str, Any],
    policy: GitHubOIDCTrustPolicy,
    replay_connection: sqlite3.Connection,
    *,
    now: int,
) -> ConsumedGitHubOIDCGrant:
    """Verify signature and exact workflow policy before atomically consuming jti."""
    identity = verify_and_validate_github_oidc_token(token, jwks, policy, now=now)
    replay_record = consume_github_oidc_identity_once(
        replay_connection, identity, now=now
    )
    return ConsumedGitHubOIDCGrant(identity=identity, replay_record=replay_record)
