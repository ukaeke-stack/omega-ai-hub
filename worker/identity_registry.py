"""Persistent registry primitives for OMEGA worker identities.

This module records identities and certificate fingerprints. It does NOT parse
X.509 certificates, validate chains, terminate TLS, or establish mTLS identity.
Only a separately trusted certificate-issuance/control-plane component may
register a fingerprint obtained from a verified certificate.
"""
from __future__ import annotations

import json
import re
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone


class WorkerIdentityError(ValueError):
    """Worker identity registration or authorization failed."""


_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
_PACK = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
MAX_CERTIFICATE_LIFETIME = timedelta(minutes=15)


@dataclass(frozen=True)
class RegisteredWorker:
    worker_id: str
    pool: str
    status: str
    allowed_capability_packs: tuple[str, ...]
    certificate_sha256: str
    certificate_not_before: str
    certificate_not_after: str


def _aware(value: datetime, field: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise WorkerIdentityError(f"{field} must be timezone-aware")
    return value.astimezone(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _event(connection: sqlite3.Connection, event_type: str, worker_id: str,
           detail: dict, now: datetime) -> None:
    connection.execute(
        """INSERT INTO omega_worker_identity_events
           (id,event_type,worker_id,detail_json,created_at) VALUES (?,?,?,?,?)""",
        (str(uuid.uuid4()), event_type, worker_id,
         json.dumps(detail, sort_keys=True, separators=(",", ":")), _stamp(now)),
    )


def initialize_worker_identity_schema(connection: sqlite3.Connection) -> None:
    if not isinstance(connection, sqlite3.Connection):
        raise WorkerIdentityError("A SQLite connection is required")
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS omega_workers (
            worker_id TEXT PRIMARY KEY,
            pool TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('active','suspended','revoked')),
            allowed_capability_packs_json TEXT NOT NULL,
            registered_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS omega_worker_certificates (
            fingerprint_sha256 TEXT PRIMARY KEY,
            worker_id TEXT NOT NULL REFERENCES omega_workers(worker_id),
            not_before TEXT NOT NULL,
            not_after TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('active','revoked')),
            registered_at TEXT NOT NULL,
            revoked_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_omega_worker_certificates_worker
            ON omega_worker_certificates(worker_id,status);
        CREATE TABLE IF NOT EXISTS omega_worker_identity_events (
            id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            worker_id TEXT NOT NULL,
            detail_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_omega_worker_identity_events_worker
            ON omega_worker_identity_events(worker_id,created_at,id);
        CREATE TRIGGER IF NOT EXISTS omega_worker_identity_events_no_update
            BEFORE UPDATE ON omega_worker_identity_events
            BEGIN SELECT RAISE(ABORT, 'worker identity events are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS omega_worker_identity_events_no_delete
            BEFORE DELETE ON omega_worker_identity_events
            BEGIN SELECT RAISE(ABORT, 'worker identity events are append-only'); END;
        """
    )


def register_worker(connection: sqlite3.Connection, worker_id: str, pool: str,
                    allowed_capability_packs: tuple[str, ...] | list[str],
                    registered_by: str, *, now: datetime | None = None) -> None:
    current = _aware(now or datetime.now(timezone.utc), "now")
    if not isinstance(worker_id, str) or not _ID.fullmatch(worker_id):
        raise WorkerIdentityError("Worker ID must be a canonical lowercase ASCII identifier")
    if not isinstance(pool, str) or not _ID.fullmatch(pool):
        raise WorkerIdentityError("Worker pool must be a canonical lowercase ASCII identifier")
    if not isinstance(registered_by, str) or not registered_by.strip() or len(registered_by) > 160:
        raise WorkerIdentityError("registered_by must be a non-empty audit identity")
    if not isinstance(allowed_capability_packs, (tuple, list)):
        raise WorkerIdentityError("Capability packs must be a list or tuple")
    packs = tuple(allowed_capability_packs)
    if any(not isinstance(p, str) or not _PACK.fullmatch(p) for p in packs):
        raise WorkerIdentityError("Capability packs must be unique canonical identifiers")
    if len(packs) != len(set(packs)):
        raise WorkerIdentityError("Capability packs must be unique canonical identifiers")
    connection.execute(
        """INSERT INTO omega_workers
           (worker_id,pool,status,allowed_capability_packs_json,registered_by,created_at,updated_at)
           VALUES (?,?, 'active', ?,?,?,?)""",
        (worker_id, pool, json.dumps(packs), registered_by.strip(), _stamp(current), _stamp(current)),
    )
    _event(connection, "worker_registered", worker_id,
           {"pool": pool, "allowed_capability_packs": list(packs)}, current)


def register_worker_certificate(connection: sqlite3.Connection, worker_id: str,
                                fingerprint_sha256: str, not_before: datetime,
                                not_after: datetime, *, now: datetime | None = None) -> None:
    current = _aware(now or datetime.now(timezone.utc), "now")
    start, end = _aware(not_before, "not_before"), _aware(not_after, "not_after")
    if not isinstance(worker_id, str) or not _ID.fullmatch(worker_id):
        raise WorkerIdentityError("Worker ID must be a canonical lowercase ASCII identifier")
    if not isinstance(fingerprint_sha256, str) or not _FINGERPRINT.fullmatch(fingerprint_sha256):
        raise WorkerIdentityError("Certificate fingerprint must be lowercase SHA-256 hex")
    if end <= start or end - start > MAX_CERTIFICATE_LIFETIME:
        raise WorkerIdentityError("Certificate validity must be positive and no longer than 15 minutes")
    if end <= current:
        raise WorkerIdentityError("Cannot register an expired certificate")
    worker = connection.execute(
        "SELECT status FROM omega_workers WHERE worker_id=?", (worker_id,)
    ).fetchone()
    if worker is None or worker["status"] != "active":
        raise WorkerIdentityError("Worker is not registered and active")
    connection.execute(
        """INSERT INTO omega_worker_certificates
           (fingerprint_sha256,worker_id,not_before,not_after,status,registered_at)
           VALUES (?,?,?,?, 'active',?)""",
        (fingerprint_sha256, worker_id, _stamp(start), _stamp(end), _stamp(current)),
    )
    _event(connection, "worker_certificate_registered", worker_id,
           {"certificate_sha256": fingerprint_sha256, "not_before": _stamp(start),
            "not_after": _stamp(end)}, current)


def resolve_worker_certificate(connection: sqlite3.Connection, fingerprint_sha256: str,
                               *, now: datetime | None = None) -> RegisteredWorker:
    current = _aware(now or datetime.now(timezone.utc), "now")
    if not isinstance(fingerprint_sha256, str) or not _FINGERPRINT.fullmatch(fingerprint_sha256):
        raise WorkerIdentityError("Certificate fingerprint must be lowercase SHA-256 hex")
    row = connection.execute(
        """SELECT w.worker_id,w.pool,w.status,w.allowed_capability_packs_json,
                  c.fingerprint_sha256,c.not_before,c.not_after,c.status AS certificate_status
           FROM omega_worker_certificates c JOIN omega_workers w ON w.worker_id=c.worker_id
           WHERE c.fingerprint_sha256=?""",
        (fingerprint_sha256,),
    ).fetchone()
    if row is None or row["certificate_status"] != "active":
        raise WorkerIdentityError("Certificate is unknown or revoked")
    if row["status"] != "active":
        raise WorkerIdentityError("Worker is not active")
    start = datetime.fromisoformat(row["not_before"])
    end = datetime.fromisoformat(row["not_after"])
    if current < start or current >= end:
        raise WorkerIdentityError("Certificate is outside its validity window")
    packs = json.loads(row["allowed_capability_packs_json"])
    return RegisteredWorker(
        worker_id=row["worker_id"], pool=row["pool"], status=row["status"],
        allowed_capability_packs=tuple(packs), certificate_sha256=row["fingerprint_sha256"],
        certificate_not_before=row["not_before"], certificate_not_after=row["not_after"],
    )


def set_worker_status(connection: sqlite3.Connection, worker_id: str, status: str,
                      *, now: datetime | None = None) -> None:
    current = _aware(now or datetime.now(timezone.utc), "now")
    if not isinstance(worker_id, str) or not _ID.fullmatch(worker_id):
        raise WorkerIdentityError("Worker ID must be a canonical lowercase ASCII identifier")
    if not isinstance(status, str) or status not in {"active", "suspended", "revoked"}:
        raise WorkerIdentityError("Unknown worker status")
    row = connection.execute("SELECT status FROM omega_workers WHERE worker_id=?", (worker_id,)).fetchone()
    if row is None:
        raise WorkerIdentityError("Worker is not registered")
    if row["status"] == "revoked" and status != "revoked":
        raise WorkerIdentityError("Revoked worker identities are terminal")
    if row["status"] == status:
        return
    connection.execute(
        "UPDATE omega_workers SET status=?,updated_at=? WHERE worker_id=?",
        (status, _stamp(current), worker_id),
    )
    if status == "revoked":
        connection.execute(
            """UPDATE omega_worker_certificates
               SET status='revoked', revoked_at=?
               WHERE worker_id=? AND status='active'""",
            (_stamp(current), worker_id),
        )
    _event(connection, "worker_status_changed", worker_id,
           {"previous_status": row["status"], "status": status}, current)


def revoke_worker_certificate(connection: sqlite3.Connection, fingerprint_sha256: str,
                               *, now: datetime | None = None) -> None:
    current = _aware(now or datetime.now(timezone.utc), "now")
    if not isinstance(fingerprint_sha256, str) or not _FINGERPRINT.fullmatch(fingerprint_sha256):
        raise WorkerIdentityError("Certificate fingerprint must be lowercase SHA-256 hex")
    row = connection.execute(
        "SELECT worker_id,status FROM omega_worker_certificates WHERE fingerprint_sha256=?",
        (fingerprint_sha256,),
    ).fetchone()
    if row is None:
        raise WorkerIdentityError("Certificate is unknown")
    if row["status"] == "revoked":
        return
    connection.execute(
        """UPDATE omega_worker_certificates SET status='revoked',revoked_at=?
           WHERE fingerprint_sha256=?""",
        (_stamp(current), fingerprint_sha256),
    )
    _event(connection, "worker_certificate_revoked", row["worker_id"],
           {"certificate_sha256": fingerprint_sha256}, current)
