"""SQLite-backed worker lease primitives.

This module is deliberately not wired to HTTP routes or a worker runtime. Callers
must authenticate worker identity out-of-band before invoking these functions.
Use PostgreSQL with equivalent row-locking semantics before multi-host production.
"""
from __future__ import annotations

import json
import re
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from app.worker_protocol import (
    InvalidWorkerTransition,
    issue_lease_credential,
    lease_generation_matches,
    lease_token_matches,
    validate_worker_transition,
)

ACTIVE_STATES = ("claimed", "building", "scanning", "testing")


class LeaseError(ValueError):
    """A lease operation failed its ownership, expiry, or state checks."""


@dataclass(frozen=True)
class ClaimedJob:
    job_id: str
    repository_id: str
    source_revision: str
    vault_snapshot: dict
    worker_id: str
    lease_token: str
    lease_generation: int
    lease_expires_at: str
    attempt: int


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _bounded_integer(value: int, field: str, minimum: int, maximum: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise LeaseError(f"{field} must be an integer between {minimum} and {maximum}")


def initialize_worker_lease_schema(connection: sqlite3.Connection) -> None:
    """Create lease storage and immutable events; safe to call at startup/migration."""
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS worker_leases (
            job_id TEXT PRIMARY KEY REFERENCES installation_jobs(id),
            state TEXT NOT NULL CHECK (state IN
                ('queued','claimed','building','scanning','testing','succeeded','failed','cancelled')),
            worker_id TEXT,
            token_sha256 TEXT,
            generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
            attempt INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
            max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 10),
            lease_expires_at TEXT,
            cancellation_requested INTEGER NOT NULL DEFAULT 0 CHECK (cancellation_requested IN (0,1)),
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_worker_leases_claim
            ON worker_leases(state, lease_expires_at, updated_at);
        CREATE TABLE IF NOT EXISTS worker_lease_events (
            id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL REFERENCES installation_jobs(id),
            event_type TEXT NOT NULL,
            detail_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_worker_lease_events_job
            ON worker_lease_events(job_id, created_at, id);
        CREATE TRIGGER IF NOT EXISTS worker_lease_events_no_update
            BEFORE UPDATE ON worker_lease_events
            BEGIN SELECT RAISE(ABORT, 'worker lease events are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS worker_lease_events_no_delete
            BEFORE DELETE ON worker_lease_events
            BEGIN SELECT RAISE(ABORT, 'worker lease events are append-only'); END;
        """
    )


def _event(connection: sqlite3.Connection, job_id: str, event_type: str, detail: dict) -> None:
    connection.execute(
        "INSERT INTO worker_lease_events (id,job_id,event_type,detail_json,created_at) VALUES (?,?,?,?,?)",
        (str(uuid.uuid4()), job_id, event_type, json.dumps(detail, sort_keys=True), _stamp(_now())),
    )


def _recover_expired(connection: sqlite3.Connection, now: datetime) -> None:
    rows = connection.execute(
        """SELECT job_id, state, generation, attempt, max_attempts, cancellation_requested
           FROM worker_leases
           WHERE state IN ('claimed','building','scanning','testing')
             AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?""",
        (_stamp(now),),
    ).fetchall()
    for row in rows:
        if row["cancellation_requested"]:
            connection.execute(
                """UPDATE worker_leases SET state='cancelled', token_sha256=NULL,
                   worker_id=NULL, lease_expires_at=NULL, updated_at=? WHERE job_id=?""",
                (_stamp(now), row["job_id"]),
            )
            _event(connection, row["job_id"], "cancelled_after_lease_expiry", {
                "generation": row["generation"], "attempt": row["attempt"],
            })
        elif row["attempt"] >= row["max_attempts"]:
            connection.execute(
                """UPDATE worker_leases SET state='failed', token_sha256=NULL,
                   worker_id=NULL, lease_expires_at=NULL, updated_at=? WHERE job_id=?""",
                (_stamp(now), row["job_id"]),
            )
            _event(connection, row["job_id"], "lease_exhausted", {
                "generation": row["generation"], "attempt": row["attempt"],
            })
        else:
            connection.execute(
                """UPDATE worker_leases SET state='queued', token_sha256=NULL,
                   worker_id=NULL, lease_expires_at=NULL, updated_at=? WHERE job_id=?""",
                (_stamp(now), row["job_id"]),
            )
            _event(connection, row["job_id"], "lease_expired", {
                "generation": row["generation"], "attempt": row["attempt"],
            })


def claim_next_job(
    connection: sqlite3.Connection,
    worker_id: str,
    *,
    lease_seconds: int = 90,
    max_attempts: int = 3,
    vault_repository: str | None = None,
    require_artifact: bool = False,
) -> ClaimedJob | None:
    """Atomically claim one approved, queued job. Raw token is returned once only."""
    if (
        not isinstance(worker_id, str)
        or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", worker_id)
    ):
        raise LeaseError("Worker identity must be a canonical lowercase ASCII identifier")
    _bounded_integer(lease_seconds, "Lease duration", 15, 900)
    _bounded_integer(max_attempts, "max_attempts", 1, 10)
    if vault_repository is not None and (
        not isinstance(vault_repository, str)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", vault_repository)
    ):
        raise LeaseError("Vault repository filter must be owner/name")
    if not isinstance(require_artifact, bool):
        raise LeaseError("require_artifact must be boolean")

    connection.execute("BEGIN IMMEDIATE")
    try:
        now = _now()
        _recover_expired(connection, now)
        row = connection.execute(
            """SELECT j.id, j.repository_id, j.source_revision, j.review_decision_id,
                      l.generation, l.attempt, l.state AS lease_state,
                      a.detail_json
               FROM installation_jobs j
               JOIN review_decisions r ON r.id=j.review_decision_id
               LEFT JOIN worker_leases l ON l.job_id=j.id
               LEFT JOIN audit_events a ON a.subject_type='installation_job'
                    AND a.subject_id=j.id AND a.event_type='installation_job.queued'
               WHERE j.status='queued' AND r.decision='approve'
                 AND r.source_revision=j.source_revision
                 AND NOT EXISTS (
                   SELECT 1 FROM review_decisions newer
                   WHERE newer.repository_id=j.repository_id
                     AND newer.source_revision=j.source_revision
                     AND (newer.created_at > r.created_at
                       OR (newer.created_at = r.created_at AND newer.rowid > r.rowid))
                 )
                 AND (l.job_id IS NULL OR l.state='queued')
                 AND (? IS NULL OR json_extract(a.detail_json, '$.vault_snapshot.destination_repository') = ?)
            """
        if require_artifact:
            query += " AND EXISTS (SELECT 1 FROM installation_job_artifacts art WHERE art.job_id=j.id)"
        query += " ORDER BY j.created_at ASC, j.id ASC LIMIT 1"
        row = connection.execute(query, (vault_repository, vault_repository)).fetchone()
        if row is None:
            connection.commit()
            return None

        snapshot = {}
        if row["detail_json"]:
            try:
                audit_detail = json.loads(row["detail_json"])
                snapshot = audit_detail.get("vault_snapshot", {})
            except (ValueError, TypeError):
                snapshot = {}
        credential = issue_lease_credential()
        generation = int(row["generation"] or 0) + 1
        attempt = int(row["attempt"] or 0) + 1
        expiry = _stamp(now + timedelta(seconds=lease_seconds))
        connection.execute(
            """INSERT INTO worker_leases
               (job_id,state,worker_id,token_sha256,generation,attempt,max_attempts,
                lease_expires_at,cancellation_requested,updated_at)
               VALUES (?, 'claimed', ?, ?, ?, ?, ?, ?, 0, ?)
               ON CONFLICT(job_id) DO UPDATE SET
                 state='claimed', worker_id=excluded.worker_id,
                 token_sha256=excluded.token_sha256, generation=excluded.generation,
                 attempt=excluded.attempt, max_attempts=worker_leases.max_attempts,
                 lease_expires_at=excluded.lease_expires_at,
                 cancellation_requested=0, updated_at=excluded.updated_at""",
            (row["id"], worker_id, credential.token_sha256, generation, attempt,
             max_attempts, expiry, _stamp(now)),
        )
        _event(connection, row["id"], "claimed", {
            "worker_id": worker_id, "generation": generation, "attempt": attempt,
            "lease_expires_at": expiry,
        })
        connection.commit()
        return ClaimedJob(
            job_id=row["id"], repository_id=row["repository_id"],
            source_revision=row["source_revision"], vault_snapshot=snapshot,
            worker_id=worker_id, lease_token=credential.token,
            lease_generation=generation, lease_expires_at=expiry, attempt=attempt,
        )
    except Exception:
        connection.rollback()
        raise


def _owned_lease(
    connection: sqlite3.Connection, job_id: str, worker_id: str,
    token: str, generation: int, now: datetime,
) -> sqlite3.Row:
    row = connection.execute(
        """SELECT l.*, j.status AS job_status, j.review_decision_id,
                  j.source_revision,
                  (SELECT newer.id FROM review_decisions newer
                   WHERE newer.repository_id=j.repository_id
                     AND newer.source_revision=j.source_revision
                   ORDER BY newer.created_at DESC, newer.rowid DESC LIMIT 1)
                      AS latest_review_decision_id,
                  (SELECT newer.decision FROM review_decisions newer
                   WHERE newer.repository_id=j.repository_id
                     AND newer.source_revision=j.source_revision
                   ORDER BY newer.created_at DESC, newer.rowid DESC LIMIT 1)
                      AS latest_review_decision
           FROM worker_leases l
           JOIN installation_jobs j ON j.id=l.job_id
           WHERE l.job_id=?""",
        (job_id,),
    ).fetchone()
    if row is None:
        raise LeaseError("Lease not found")
    # Fence a worker immediately when its queued job is cancelled or its exact
    # source revision receives a newer review decision, even if its lease token
    # and expiry remain valid.
    if (
        row["job_status"] != "queued"
        or row["latest_review_decision_id"] != row["review_decision_id"]
        or row["latest_review_decision"] != "approve"
    ):
        raise LeaseError("Installation job approval is no longer current")
    if row["worker_id"] != worker_id:
        raise LeaseError("Worker identity does not own this lease")
    if not lease_generation_matches(generation, row["generation"]):
        raise LeaseError("Stale lease generation")
    if not lease_token_matches(token, row["token_sha256"] or ""):
        raise LeaseError("Invalid lease credential")
    if not row["lease_expires_at"] or row["lease_expires_at"] <= _stamp(now):
        raise LeaseError("Lease has expired")
    if row["cancellation_requested"]:
        raise LeaseError("Cancellation has been requested")
    return row


def heartbeat(
    connection: sqlite3.Connection, job_id: str, worker_id: str,
    token: str, generation: int, *, lease_seconds: int = 90,
) -> str:
    _bounded_integer(lease_seconds, "Lease duration", 15, 900)
    connection.execute("BEGIN IMMEDIATE")
    try:
        now = _now()
        row = _owned_lease(connection, job_id, worker_id, token, generation, now)
        expiry = _stamp(now + timedelta(seconds=lease_seconds))
        connection.execute(
            "UPDATE worker_leases SET lease_expires_at=?, updated_at=? WHERE job_id=?",
            (expiry, _stamp(now), job_id),
        )
        _event(connection, job_id, "heartbeat", {"generation": generation, "lease_expires_at": expiry})
        connection.commit()
        return expiry
    except Exception:
        connection.rollback()
        raise


def transition_job(
    connection: sqlite3.Connection, job_id: str, worker_id: str,
    token: str, generation: int, target_state: str,
) -> None:
    connection.execute("BEGIN IMMEDIATE")
    try:
        now = _now()
        row = _owned_lease(connection, job_id, worker_id, token, generation, now)
        validate_worker_transition(row["state"], target_state)
        terminal = target_state in {"succeeded", "failed", "cancelled"}
        connection.execute(
            """UPDATE worker_leases SET state=?, token_sha256=?, worker_id=?,
               lease_expires_at=?, updated_at=? WHERE job_id=?""",
            (target_state, None if terminal else row["token_sha256"],
             None if terminal else worker_id, None if terminal else row["lease_expires_at"],
             _stamp(now), job_id),
        )
        _event(connection, job_id, "state_changed", {
            "from": row["state"], "to": target_state, "generation": generation,
        })
        connection.commit()
    except (InvalidWorkerTransition, LeaseError):
        connection.rollback()
        raise
    except Exception:
        connection.rollback()
        raise


def request_cancellation(connection: sqlite3.Connection, job_id: str, reason: str) -> bool:
    """Mark active work for cooperative stop; does not pretend a worker has stopped."""
    if not isinstance(reason, str):
        raise LeaseError("Cancellation reason must be text")
    connection.execute("BEGIN IMMEDIATE")
    try:
        row = connection.execute("SELECT state FROM worker_leases WHERE job_id=?", (job_id,)).fetchone()
        if row is None or row["state"] in {"succeeded", "failed", "cancelled"}:
            connection.commit()
            return False

        now = _now()
        if row["state"] == "queued":
            # Queued work has no active process to stop. Cancel it atomically so
            # a concurrent claimant cannot revive it and clear cancellation intent.
            connection.execute(
                """UPDATE worker_leases SET state='cancelled', cancellation_requested=1,
                   token_sha256=NULL, worker_id=NULL, lease_expires_at=NULL, updated_at=?
                   WHERE job_id=? AND state='queued'""",
                (_stamp(now), job_id),
            )
            _event(connection, job_id, "cancelled_before_claim", {"reason": reason[:500]})
        else:
            connection.execute(
                "UPDATE worker_leases SET cancellation_requested=1, updated_at=? WHERE job_id=?",
                (_stamp(now), job_id),
            )
            _event(connection, job_id, "cancellation_requested", {"reason": reason[:500]})
        connection.commit()
        return True
    except Exception:
        connection.rollback()
        raise



def acknowledge_cancellation(
    connection: sqlite3.Connection, job_id: str, worker_id: str,
    token: str, generation: int,
) -> None:
    """Let the current lease holder confirm cooperative shutdown after cancellation."""
    connection.execute("BEGIN IMMEDIATE")
    try:
        now = _now()
        row = connection.execute("SELECT * FROM worker_leases WHERE job_id=?", (job_id,)).fetchone()
        if row is None or not row["cancellation_requested"]:
            raise LeaseError("No cancellation is pending")
        if row["worker_id"] != worker_id:
            raise LeaseError("Worker identity does not own this lease")
        if not lease_generation_matches(generation, row["generation"]):
            raise LeaseError("Stale lease generation")
        if not lease_token_matches(token, row["token_sha256"] or ""):
            raise LeaseError("Invalid lease credential")
        if not row["lease_expires_at"] or row["lease_expires_at"] <= _stamp(now):
            raise LeaseError("Lease has expired")
        connection.execute(
            """UPDATE worker_leases SET state='cancelled', worker_id=NULL,
               token_sha256=NULL, lease_expires_at=NULL, updated_at=? WHERE job_id=?""",
            (_stamp(now), job_id),
        )
        _event(connection, job_id, "cancellation_acknowledged", {"generation": generation})
        connection.commit()
    except Exception:
        connection.rollback()
        raise
