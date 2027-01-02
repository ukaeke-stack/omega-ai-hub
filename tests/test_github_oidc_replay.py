import sqlite3
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from worker.github_oidc_policy import VerifiedGitHubWorkflowIdentity
from worker.github_oidc_replay import GitHubOIDCReplayError, consume_github_oidc_identity_once


NOW = 1_800_000_000


def identity(**changes):
    base = VerifiedGitHubWorkflowIdentity(
        issuer="https://token.actions.githubusercontent.com",
        audience="urn:omega-ai-hub:worker-bootstrap:v1",
        subject="repo:ukaeke-stack@337193367/omega-ai-hub@1520543274:ref:refs/heads/main",
        repository="ukaeke-stack/omega-ai-hub",
        repository_id="1520543274",
        repository_owner_id="337193367",
        ref="refs/heads/main",
        event_name="workflow_dispatch",
        workflow_ref="ukaeke-stack/omega-ai-hub/.github/workflows/worker.yml@refs/heads/main",
        workflow_sha="a" * 40,
        job_workflow_ref="ukaeke-stack/omega-ai-hub/.github/workflows/worker.yml@refs/heads/main",
        job_workflow_sha="b" * 40,
        run_id="1001", run_attempt="1", run_number="77", commit_sha="c" * 40,
        actor_id="1234", token_id="jti-1", issued_at=NOW-30, expires_at=NOW+240,
    )
    return replace(base, **changes)


def db():
    connection = sqlite3.connect(":memory:", isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("""CREATE TABLE github_oidc_token_replays (
        token_id TEXT PRIMARY KEY, issuer TEXT NOT NULL, audience TEXT NOT NULL,
        repository_id TEXT NOT NULL, run_id TEXT NOT NULL, run_attempt TEXT NOT NULL,
        issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER NOT NULL
    )""")
    connection.execute("CREATE INDEX idx_github_oidc_token_replays_expiry ON github_oidc_token_replays(expires_at)")
    connection.execute("""CREATE TABLE github_oidc_run_attempts (
        issuer TEXT NOT NULL, audience TEXT NOT NULL, repository_id TEXT NOT NULL,
        run_id TEXT NOT NULL, run_attempt TEXT NOT NULL, consumed_at INTEGER NOT NULL,
        PRIMARY KEY(issuer,audience,repository_id,run_id,run_attempt)
    )""")
    return connection


def test_consumes_verified_identity_and_rejects_same_token_replay():
    connection = db()
    try:
        consumed = consume_github_oidc_identity_once(connection, identity(), now=NOW)
        assert consumed.token_id == "jti-1"
        with pytest.raises(GitHubOIDCReplayError, match="already been consumed"):
            consume_github_oidc_identity_once(connection, identity(), now=NOW+1)
    finally:
        connection.close()


def test_rejects_second_token_for_same_workflow_run_attempt():
    connection = db()
    try:
        consume_github_oidc_identity_once(connection, identity(), now=NOW)
        second = identity(token_id="jti-2")
        with pytest.raises(GitHubOIDCReplayError, match="already been consumed"):
            consume_github_oidc_identity_once(connection, second, now=NOW+1)
    finally:
        connection.close()


def test_new_run_attempt_is_distinct_and_expired_rows_are_pruned():
    connection = db()
    try:
        consume_github_oidc_identity_once(connection, identity(expires_at=NOW+1), now=NOW)
        with pytest.raises(GitHubOIDCReplayError, match="already been consumed"):
            consume_github_oidc_identity_once(
                connection, identity(token_id="jti-renewed", expires_at=NOW+200), now=NOW+2
            )
        next_attempt = identity(token_id="jti-2", run_attempt="2")
        assert consume_github_oidc_identity_once(connection, next_attempt, now=NOW+2).run_attempt == "2"
        assert connection.execute("SELECT COUNT(*) FROM github_oidc_token_replays").fetchone()[0] == 1
    finally:
        connection.close()


@pytest.mark.parametrize("changes", [
    {"expires_at": NOW}, {"issued_at": NOW+1}, {"issued_at": True},
    {"expires_at": True}, {"token_id": ""}, {"run_id": " "},
])
def test_rejects_invalid_or_expired_identity(changes):
    connection = db()
    try:
        with pytest.raises(GitHubOIDCReplayError):
            consume_github_oidc_identity_once(connection, identity(**changes), now=NOW)
        assert connection.execute("SELECT COUNT(*) FROM github_oidc_token_replays").fetchone()[0] == 0
    finally:
        connection.close()


def test_rejects_active_transaction_without_mutating_it():
    connection = db()
    try:
        connection.execute("BEGIN")
        with pytest.raises(GitHubOIDCReplayError, match="no active transaction"):
            consume_github_oidc_identity_once(connection, identity(), now=NOW)
        connection.rollback()
    finally:
        connection.close()


def test_concurrent_consumption_has_exactly_one_winner(tmp_path):
    path = tmp_path / "replay.sqlite"
    setup = sqlite3.connect(path)
    setup.execute("""CREATE TABLE github_oidc_token_replays (
        token_id TEXT PRIMARY KEY, issuer TEXT NOT NULL, audience TEXT NOT NULL,
        repository_id TEXT NOT NULL, run_id TEXT NOT NULL, run_attempt TEXT NOT NULL,
        issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER NOT NULL
    )""")
    setup.execute("""CREATE TABLE github_oidc_run_attempts (
        issuer TEXT NOT NULL, audience TEXT NOT NULL, repository_id TEXT NOT NULL,
        run_id TEXT NOT NULL, run_attempt TEXT NOT NULL, consumed_at INTEGER NOT NULL,
        PRIMARY KEY(issuer,audience,repository_id,run_id,run_attempt)
    )""")
    setup.commit()
    setup.close()
    barrier = Barrier(2)

    def attempt():
        connection = sqlite3.connect(path, timeout=5, isolation_level=None)
        try:
            barrier.wait()
            try:
                consume_github_oidc_identity_once(connection, identity(), now=NOW)
                return "success"
            except GitHubOIDCReplayError:
                return "rejected"
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt(), range(2)))
    assert results.count("success") == 1
    assert results.count("rejected") == 1
