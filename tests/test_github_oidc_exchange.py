import sqlite3

import pytest

from worker.github_oidc_exchange import verify_and_consume_github_oidc_token
from worker.github_oidc_jwt import GitHubOIDCJWTError
from worker.github_oidc_policy import GitHubOIDCTrustPolicy, GitHubOIDCPolicyError


def test_exchange_verifies_then_consumes(monkeypatch):
    from worker import github_oidc_exchange as exchange

    class Identity:
        issuer = "https://token.actions.githubusercontent.com"
        audience = "omega"
        repository_id = "1"
        run_id = "2"
        run_attempt = "1"
        token_id = "jti"
        issued_at = 100
        expires_at = 200

    seen = []
    monkeypatch.setattr(exchange, "verify_and_validate_github_oidc_token",
        lambda token, jwks, policy, *, now: (seen.append("verified") or Identity()))
    monkeypatch.setattr(exchange, "consume_github_oidc_identity_once",
        lambda connection, identity, *, now: (seen.append("consumed") or object()))
    connection = sqlite3.connect(":memory:")
    policy = GitHubOIDCTrustPolicy(
        issuer="iss", audience="aud", subject="sub", repository="owner/repo",
        repository_id="1", repository_owner_id="2", repository_visibility="public",
        ref="refs/heads/main", event_name="workflow_dispatch",
        workflow_ref="owner/repo/.github/workflows/worker.yml@refs/heads/main",
        workflow_sha="a"*40,
        job_workflow_ref="owner/repo/.github/workflows/worker.yml@refs/heads/main",
        job_workflow_sha="b"*40,
    )
    result = verify_and_consume_github_oidc_token("jwt", {"keys":[]}, policy, connection, now=150)
    assert seen == ["verified", "consumed"]
    assert result.identity.token_id == "jti"
    connection.close()


def test_invalid_signature_or_policy_never_consumes_replay(monkeypatch):
    from worker import github_oidc_exchange as exchange

    def reject(*args, **kwargs):
        raise GitHubOIDCJWTError("bad signature")

    monkeypatch.setattr(exchange, "verify_and_validate_github_oidc_token", reject)
    monkeypatch.setattr(exchange, "consume_github_oidc_identity_once",
        lambda *args, **kwargs: pytest.fail("Replay store must not be touched"))
    connection = sqlite3.connect(":memory:")
    policy = GitHubOIDCTrustPolicy(
        issuer="iss", audience="aud", subject="sub", repository="owner/repo",
        repository_id="1", repository_owner_id="2", repository_visibility="public",
        ref="refs/heads/main", event_name="workflow_dispatch",
        workflow_ref="owner/repo/.github/workflows/worker.yml@refs/heads/main",
        workflow_sha="a"*40,
        job_workflow_ref="owner/repo/.github/workflows/worker.yml@refs/heads/main",
        job_workflow_sha="b"*40,
    )
    with pytest.raises(GitHubOIDCJWTError):
        verify_and_consume_github_oidc_token("jwt", {}, policy, connection, now=150)
    connection.close()
