"""Strict policy checks for already signature-verified GitHub Actions OIDC claims.

This module does not parse or verify JWTs, fetch JWKS, authenticate a transport,
issue certificates, or authorize job execution. Callers must first perform full
OIDC/JWT cryptographic verification and then pass the verified claim mapping.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping


class GitHubOIDCPolicyError(ValueError):
    """A verified GitHub OIDC claim set is outside OMEGA's configured trust policy."""


@dataclass(frozen=True)
class GitHubOIDCTrustPolicy:
    issuer: str
    audience: str
    subject: str
    repository: str
    repository_id: str
    repository_owner_id: str
    repository_visibility: str
    ref: str
    event_name: str
    workflow_ref: str
    workflow_sha: str
    job_workflow_ref: str
    job_workflow_sha: str
    max_token_age_seconds: int = 300
    clock_skew_seconds: int = 30


@dataclass(frozen=True)
class VerifiedGitHubWorkflowIdentity:
    issuer: str
    audience: str
    subject: str
    repository: str
    repository_id: str
    repository_owner_id: str
    ref: str
    event_name: str
    workflow_ref: str
    workflow_sha: str
    job_workflow_ref: str
    job_workflow_sha: str
    run_id: str
    run_attempt: str
    run_number: str
    commit_sha: str
    actor_id: str
    token_id: str
    issued_at: int
    expires_at: int


def _required_text(claims: Mapping[str, Any], name: str) -> str:
    value = claims.get(name)
    if not isinstance(value, str) or not value or value != value.strip():
        raise GitHubOIDCPolicyError(f"OIDC claim {name} must be non-empty text")
    return value


def _positive_decimal(claims: Mapping[str, Any], name: str) -> str:
    value = _required_text(claims, name)
    if not re.fullmatch(r"[1-9][0-9]{0,19}", value):
        raise GitHubOIDCPolicyError(f"OIDC claim {name} must be a positive decimal string")
    return value


def _numeric_date(claims: Mapping[str, Any], name: str) -> int:
    value = claims.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise GitHubOIDCPolicyError(f"OIDC claim {name} must be a non-negative integer NumericDate")
    return value


def validate_verified_github_oidc_claims(
    claims: Mapping[str, Any],
    policy: GitHubOIDCTrustPolicy,
    *,
    now: int,
) -> VerifiedGitHubWorkflowIdentity:
    """Validate identity and time claims after JWT signature verification."""
    if not isinstance(claims, Mapping):
        raise GitHubOIDCPolicyError("Verified OIDC claims must be an object")
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        raise GitHubOIDCPolicyError("Current time must be a non-negative integer timestamp")
    if (
        isinstance(policy.max_token_age_seconds, bool)
        or not isinstance(policy.max_token_age_seconds, int)
        or not 1 <= policy.max_token_age_seconds <= 600
    ):
        raise GitHubOIDCPolicyError("Maximum OIDC token age must be between 1 and 600 seconds")
    if (
        isinstance(policy.clock_skew_seconds, bool)
        or not isinstance(policy.clock_skew_seconds, int)
        or not 0 <= policy.clock_skew_seconds <= 30
    ):
        raise GitHubOIDCPolicyError("OIDC clock skew must be between 0 and 30 seconds")

    exact_claims = (
        "iss", "aud", "sub", "repository", "repository_id",
        "repository_owner_id", "repository_visibility", "ref", "event_name",
        "workflow_ref", "workflow_sha", "job_workflow_ref", "job_workflow_sha",
    )
    expected = (
        policy.issuer, policy.audience, policy.subject, policy.repository,
        policy.repository_id, policy.repository_owner_id, policy.repository_visibility,
        policy.ref, policy.event_name, policy.workflow_ref, policy.workflow_sha,
        policy.job_workflow_ref, policy.job_workflow_sha,
    )
    for name, expected_value in zip(exact_claims, expected, strict=True):
        actual = _required_text(claims, name)
        if not isinstance(expected_value, str) or not expected_value:
            raise GitHubOIDCPolicyError(f"Trust policy is missing exact value for {name}")
        if actual != expected_value:
            raise GitHubOIDCPolicyError(f"OIDC claim {name} does not match the configured trust policy")

    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", policy.workflow_sha):
        raise GitHubOIDCPolicyError("Configured workflow SHA must be a full lowercase Git object ID")
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", policy.job_workflow_sha):
        raise GitHubOIDCPolicyError("Configured reusable workflow SHA must be a full lowercase Git object ID")

    issued_at = _numeric_date(claims, "iat")
    not_before = _numeric_date(claims, "nbf")
    expires_at = _numeric_date(claims, "exp")
    skew = policy.clock_skew_seconds
    if issued_at > now + skew or not_before > now + skew:
        raise GitHubOIDCPolicyError("OIDC token is not yet valid")
    if expires_at <= now - skew:
        raise GitHubOIDCPolicyError("OIDC token has expired")
    if issued_at > now or now - issued_at > policy.max_token_age_seconds + skew:
        raise GitHubOIDCPolicyError("OIDC token is outside the permitted age window")
    if expires_at <= issued_at or expires_at - issued_at > policy.max_token_age_seconds + skew:
        raise GitHubOIDCPolicyError("OIDC token lifetime exceeds the configured maximum")

    commit_sha = _required_text(claims, "sha")
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit_sha):
        raise GitHubOIDCPolicyError("OIDC claim sha must be a full lowercase Git object ID")

    return VerifiedGitHubWorkflowIdentity(
        issuer=policy.issuer,
        audience=policy.audience,
        subject=policy.subject,
        repository=policy.repository,
        repository_id=policy.repository_id,
        repository_owner_id=policy.repository_owner_id,
        ref=policy.ref,
        event_name=policy.event_name,
        workflow_ref=policy.workflow_ref,
        workflow_sha=policy.workflow_sha,
        job_workflow_ref=policy.job_workflow_ref,
        job_workflow_sha=policy.job_workflow_sha,
        run_id=_positive_decimal(claims, "run_id"),
        run_attempt=_positive_decimal(claims, "run_attempt"),
        run_number=_positive_decimal(claims, "run_number"),
        commit_sha=commit_sha,
        actor_id=_positive_decimal(claims, "actor_id"),
        token_id=_required_text(claims, "jti"),
        issued_at=issued_at,
        expires_at=expires_at,
    )
