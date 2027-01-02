"""Fail-closed pre-execution worker job preparation pipeline.

This composes authentication, contract validation, archive verification,
one-time replay consumption and safe extraction. It never executes source code
or starts a worker process.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping

from worker.archive_extraction import extract_verified_source_archive
from worker.archive_verification import VerifiedArchive, verify_source_archive
from worker.job_authentication import AuthenticatedWorkerJob, verify_signed_worker_job_json
from worker.job_contract import WorkerJobSecurityContract, validate_worker_job_security_contract
from worker.job_replay import consume_worker_job_once
from worker.trusted_keyring import TrustedWorkerKeyring
from worker.snapshot_manifest_verification import (
    VerifiedSnapshotManifest,
    verify_agent_reach_snapshot_manifest,
)


@dataclass(frozen=True)
class PreparedWorkerJob:
    authenticated_job: AuthenticatedWorkerJob
    security_contract: WorkerJobSecurityContract
    verified_archive: VerifiedArchive
    verified_snapshot: VerifiedSnapshotManifest
    source_root: Path
    payload_sha256: str


def prepare_worker_job(
    raw_signed_envelope: bytes | str,
    trusted_public_keys: Mapping[str, str | bytes] | TrustedWorkerKeyring,
    archive_bytes: bytes,
    replay_connection: sqlite3.Connection,
    disposable_workspace: str | Path,
    *,
    now: datetime | None = None,
) -> PreparedWorkerJob:
    """Authenticate and safely stage one job; reject before execution on failure.

    Replay consumption occurs after signature/schema/contract/archive validation
    but before extraction. If extraction fails, the job ID remains consumed;
    issue a new signed job rather than retrying a potentially partial workspace.
    """
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("worker preparation clock must be timezone-aware")

    authenticated = verify_signed_worker_job_json(raw_signed_envelope, trusted_public_keys, now=current)
    contract = validate_worker_job_security_contract(authenticated.job, now=current)
    verified = verify_source_archive(archive_bytes, contract.archive_sha256)
    payload_digest = consume_worker_job_once(
        replay_connection, authenticated, contract, now=current
    )
    source_root = extract_verified_source_archive(
        archive_bytes,
        contract.archive_sha256,
        disposable_workspace,
        verified=verified,
    )
    snapshot = verify_agent_reach_snapshot_manifest(
        source_root,
        expected_source_repository=authenticated.job["source"]["upstream_url"],
        expected_source_commit=contract.source_commit,
    )
    return PreparedWorkerJob(
        authenticated_job=authenticated,
        security_contract=contract,
        verified_archive=verified,
        verified_snapshot=snapshot,
        source_root=source_root,
        payload_sha256=payload_digest,
    )
