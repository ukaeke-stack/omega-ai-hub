"""Transactional one-time job-ID consumption for SQLite-backed replay defense.

The caller owns database provisioning, durability, access controls, backups and
retention. Use a dedicated connection with no open transaction per operation.
"""
from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timezone

from worker.job_authentication import AuthenticatedWorkerJob
from worker.job_contract import WorkerJobSecurityContract


class WorkerJobReplayError(ValueError):
    """A worker job has already been consumed or replay storage is invalid."""


def initialize_worker_job_replay_store(connection: sqlite3.Connection) -> None:
    """Create the durable uniqueness ledger in the caller-managed SQLite DB."""
    if not isinstance(connection, sqlite3.Connection):
        raise WorkerJobReplayError("a SQLite connection is required")
    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS omega_worker_job_replay (
                job_id TEXT PRIMARY KEY NOT NULL,
                key_id TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                consumed_at TEXT NOT NULL
            ) WITHOUT ROWID
            """
        )
        connection.commit()
    except sqlite3.Error:
        connection.rollback()
        raise WorkerJobReplayError("could not initialize replay ledger") from None


def consume_worker_job_once(
    connection: sqlite3.Connection,
    authenticated: AuthenticatedWorkerJob,
    contract: WorkerJobSecurityContract,
    *,
    now: datetime | None = None,
) -> str:
    """Atomically consume one authenticated, contract-validated job identifier."""
    if not isinstance(connection, sqlite3.Connection):
        raise WorkerJobReplayError("a SQLite connection is required")
    if not isinstance(authenticated, AuthenticatedWorkerJob) or not isinstance(
        contract, WorkerJobSecurityContract
    ):
        raise WorkerJobReplayError("authenticated job and validated contract are required")
    job = authenticated.job
    if job.get("job_id") != contract.job_id:
        raise WorkerJobReplayError("authenticated job and security contract identities differ")
    payload_digest = hashlib.sha256(authenticated.canonical_payload).hexdigest()
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise WorkerJobReplayError("replay-store clock must be timezone-aware")
    current = current.astimezone(timezone.utc)
    if contract.expires_at <= current:
        raise WorkerJobReplayError("worker job expired before replay consumption")
    if contract.issued_at > current:
        raise WorkerJobReplayError("worker job issue time is in the future")

    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            """
            INSERT INTO omega_worker_job_replay
                (job_id, key_id, payload_sha256, issued_at, expires_at, consumed_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                contract.job_id,
                authenticated.key_id,
                payload_digest,
                contract.issued_at.isoformat(),
                contract.expires_at.isoformat(),
                current.isoformat(),
            ),
        )
        connection.commit()
    except sqlite3.IntegrityError:
        connection.rollback()
        raise WorkerJobReplayError("worker job ID has already been consumed") from None
    except sqlite3.Error:
        connection.rollback()
        raise WorkerJobReplayError("could not atomically consume worker job ID") from None
    return payload_digest
