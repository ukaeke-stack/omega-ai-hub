from dataclasses import replace

import pytest

from worker.github_oidc_policy import (
    GitHubOIDCPolicyError,
    GitHubOIDCTrustPolicy,
    validate_verified_github_oidc_claims,
)


NOW = 1_800_000_000
WORKFLOW_SHA = "a" * 40
JOB_WORKFLOW_SHA = "b" * 40
COMMIT_SHA = "c" * 40


@pytest.fixture
def policy():
    return GitHubOIDCTrustPolicy(
        issuer="https://token.actions.githubusercontent.com",
        audience="urn:omega-ai-hub:worker-bootstrap:v1",
        subject="repo:ukaeke-stack@337193367/omega-ai-hub@1520543274:ref:refs/heads/main",
        repository="ukaeke-stack/omega-ai-hub",
        repository_id="1520543274",
        repository_owner_id="337193367",
        repository_visibility="public",
        ref="refs/heads/main",
        event_name="workflow_dispatch",
        workflow_ref="ukaeke-stack/omega-ai-hub/.github/workflows/worker.yml@refs/heads/main",
        workflow_sha=WORKFLOW_SHA,
        job_workflow_ref="ukaeke-stack/omega-ai-hub/.github/workflows/worker.yml@refs/heads/main",
        job_workflow_sha=JOB_WORKFLOW_SHA,
    )


@pytest.fixture
def claims(policy):
    return {
        "iss": policy.issuer,
        "aud": policy.audience,
        "sub": policy.subject,
        "repository": policy.repository,
        "repository_id": policy.repository_id,
        "repository_owner_id": policy.repository_owner_id,
        "repository_visibility": policy.repository_visibility,
        "ref": policy.ref,
        "event_name": policy.event_name,
        "workflow_ref": policy.workflow_ref,
        "workflow_sha": policy.workflow_sha,
        "job_workflow_ref": policy.job_workflow_ref,
        "job_workflow_sha": policy.job_workflow_sha,
        "run_id": "1001",
        "run_attempt": "2",
        "run_number": "77",
        "sha": COMMIT_SHA,
        "actor_id": "1234",
        "jti": "opaque-token-id",
        "iat": NOW - 30,
        "nbf": NOW - 30,
        "exp": NOW + 240,
    }


def test_accepts_only_fully_pinned_verified_claim_set(policy, claims):
    identity = validate_verified_github_oidc_claims(claims, policy, now=NOW)
    assert identity.repository_id == "1520543274"
    assert identity.repository_owner_id == "337193367"
    assert identity.run_id == "1001"
    assert identity.run_attempt == "2"
    assert identity.token_id == "opaque-token-id"
    assert identity.commit_sha == COMMIT_SHA


@pytest.mark.parametrize(
    "claim,value",
    [
        ("iss", "https://attacker.invalid"),
        ("aud", "urn:omega-ai-hub:wrong-audience"),
        ("sub", "repo:ukaeke-stack/omega-ai-hub:ref:refs/heads/main"),
        ("repository_id", "1"),
        ("repository_owner_id", "2"),
        ("repository_visibility", "private"),
        ("ref", "refs/heads/feature"),
        ("event_name", "pull_request"),
        ("workflow_ref", "untrusted/workflow.yml@refs/heads/main"),
        ("job_workflow_ref", "untrusted/reusable.yml@refs/heads/main"),
        ("workflow_sha", "d" * 40),
        ("job_workflow_sha", "e" * 40),
    ],
)
def test_rejects_identity_claim_mismatch(policy, claims, claim, value):
    claims[claim] = value
    with pytest.raises(GitHubOIDCPolicyError, match="does not match"):
        validate_verified_github_oidc_claims(claims, policy, now=NOW)


@pytest.mark.parametrize(
    "claim,value",
    [
        ("run_id", "0"),
        ("run_attempt", "-1"),
        ("run_number", 77),
        ("actor_id", "not-a-number"),
        ("jti", ""),
        ("sha", "not-a-full-sha"),
        ("iat", True),
        ("nbf", "1800000000"),
        ("exp", NOW + 1000),
    ],
)
def test_rejects_malformed_run_and_time_claims(policy, claims, claim, value):
    claims[claim] = value
    with pytest.raises(GitHubOIDCPolicyError):
        validate_verified_github_oidc_claims(claims, policy, now=NOW)



def test_rejects_multi_valued_audience(policy, claims):
    claims["aud"] = [policy.audience, "another-audience"]
    with pytest.raises(GitHubOIDCPolicyError, match="aud must be non-empty text"):
        validate_verified_github_oidc_claims(claims, policy, now=NOW)



def test_rejects_expired_token(policy, claims):
    claims["exp"] = NOW - 60
    with pytest.raises(GitHubOIDCPolicyError, match="expired"):
        validate_verified_github_oidc_claims(claims, policy, now=NOW)


def test_rejects_token_issued_too_far_in_future(policy, claims):
    claims["iat"] = NOW + 31
    claims["nbf"] = NOW + 31
    claims["exp"] = NOW + 200
    with pytest.raises(GitHubOIDCPolicyError, match="not yet valid"):
        validate_verified_github_oidc_claims(claims, policy, now=NOW)


def test_rejects_stale_token(policy, claims):
    claims["iat"] = NOW - 400
    claims["nbf"] = NOW - 400
    claims["exp"] = NOW + 100
    with pytest.raises(GitHubOIDCPolicyError, match="age window"):
        validate_verified_github_oidc_claims(claims, policy, now=NOW)


def test_rejects_missing_exact_workflow_pin(policy, claims):
    unsafe_policy = replace(policy, workflow_sha="")
    with pytest.raises(GitHubOIDCPolicyError, match="missing exact value"):
        validate_verified_github_oidc_claims(claims, unsafe_policy, now=NOW)


def test_rejects_unbounded_clock_skew(policy, claims):
    unsafe_policy = replace(policy, clock_skew_seconds=31)
    with pytest.raises(GitHubOIDCPolicyError, match="clock skew"):
        validate_verified_github_oidc_claims(claims, unsafe_policy, now=NOW)
