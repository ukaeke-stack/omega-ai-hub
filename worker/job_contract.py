"""Fail-closed security-contract checks for a control-plane-issued worker job.

This module validates security-critical job fields. It does not authenticate a
worker, validate the full JSON Schema, create a sandbox, or enforce egress.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from worker.egress_policy import EgressPolicy, EgressPolicyError, validate_worker_egress_policy


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_REQUIRED_POLICY_FLAGS = frozenset({
    "credential_free_test",
    "no_host_mounts",
    "no_docker_socket",
    "non_root",
    "no_cloud_metadata",
})
MAX_JOB_LIFETIME = timedelta(hours=24)
MAX_ISSUED_CLOCK_SKEW = timedelta(seconds=30)


class WorkerJobContractError(ValueError):
    """A worker job fails the OMEGA security contract."""


@dataclass(frozen=True)
class WorkerJobSecurityContract:
    job_id: str
    issued_at: datetime
    expires_at: datetime
    source_commit: str
    vault_repository: str
    vault_commit: str
    archive_sha256: str
    egress: EgressPolicy


def _parse_aware_datetime(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise WorkerJobContractError(f"{field} must be an ISO-8601 date-time")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    except ValueError:
        raise WorkerJobContractError(f"{field} must be an ISO-8601 date-time") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise WorkerJobContractError(f"{field} must include an explicit timezone")
    return parsed.astimezone(timezone.utc)


def validate_worker_job_security_contract(
    job: Mapping[str, Any],
    *,
    now: datetime | None = None,
) -> WorkerJobSecurityContract:
    """Validate immutable-source, isolation, egress and job-expiry requirements.

    The caller must separately validate the complete worker-job-v1 JSON Schema
    and authenticate/authorize the control-plane issuer.
    """
    if not isinstance(job, Mapping):
        raise WorkerJobContractError("worker job must be an object")

    job_id = job.get("job_id")
    if not isinstance(job_id, str) or len(job_id) != 36:
        raise WorkerJobContractError("job_id must be a canonical UUID")
    try:
        parsed_uuid = uuid.UUID(job_id)
    except (ValueError, AttributeError):
        raise WorkerJobContractError("job_id must be a canonical UUID") from None
    if str(parsed_uuid) != job_id:
        raise WorkerJobContractError("job_id must be a lowercase canonical UUID")

    issued_at = _parse_aware_datetime(job.get("issued_at"), "issued_at")
    expires_at = _parse_aware_datetime(job.get("expires_at"), "expires_at")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise WorkerJobContractError("validation clock must be timezone-aware")
    current = current.astimezone(timezone.utc)
    if issued_at > current + MAX_ISSUED_CLOCK_SKEW:
        raise WorkerJobContractError("job issue time is too far in the future")
    if expires_at <= current:
        raise WorkerJobContractError("worker job has expired")
    if expires_at <= issued_at:
        raise WorkerJobContractError("job expiry must be after issue time")
    if expires_at - issued_at > MAX_JOB_LIFETIME:
        raise WorkerJobContractError("job lifetime exceeds 24 hours")

    source = job.get("source")
    if not isinstance(source, Mapping):
        raise WorkerJobContractError("source must be an object")
    source_commit = source.get("commit_sha")
    if not isinstance(source_commit, str) or not _COMMIT_RE.fullmatch(source_commit):
        raise WorkerJobContractError("source commit must be a full lowercase Git SHA")

    snapshot = job.get("vault_snapshot")
    if not isinstance(snapshot, Mapping):
        raise WorkerJobContractError("vault_snapshot must be an object")
    repository = snapshot.get("repository")
    if not isinstance(repository, str) or not re.fullmatch(
        r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9_.-]{1,100}", repository
    ):
        raise WorkerJobContractError("vault repository must be owner/name")
    vault_commit = snapshot.get("commit_sha")
    if not isinstance(vault_commit, str) or not _COMMIT_RE.fullmatch(vault_commit):
        raise WorkerJobContractError("vault commit must be a full lowercase Git SHA")
    archive_sha256 = snapshot.get("archive_sha256")
    if not isinstance(archive_sha256, str) or not _SHA256_RE.fullmatch(archive_sha256):
        raise WorkerJobContractError("vault archive must have a lowercase SHA-256 digest")
    if snapshot.get("upstream_sync") is not False:
        raise WorkerJobContractError("upstream auto-sync must be disabled")

    build = job.get("build")
    if not isinstance(build, Mapping) or build.get("source_read_only") is not True:
        raise WorkerJobContractError("source must be mounted read-only")

    flags = job.get("policy")
    if not isinstance(flags, Mapping) or set(flags) != _REQUIRED_POLICY_FLAGS:
        raise WorkerJobContractError("worker isolation policy flags are incomplete or unexpected")
    if any(flags.get(flag) is not True for flag in _REQUIRED_POLICY_FLAGS):
        raise WorkerJobContractError("credential-free, non-root, no-mount and metadata isolation are mandatory")

    try:
        egress = validate_worker_egress_policy(job.get("network_policy"))
    except EgressPolicyError as exc:
        raise WorkerJobContractError(f"invalid worker egress policy: {exc}") from None

    return WorkerJobSecurityContract(
        job_id=job_id,
        issued_at=issued_at,
        expires_at=expires_at,
        source_commit=source_commit,
        vault_repository=repository,
        vault_commit=vault_commit,
        archive_sha256=archive_sha256,
        egress=egress,
    )
