from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from worker.identity_registry import (
    WorkerIdentityError,
    initialize_worker_identity_schema,
    register_worker,
    register_worker_certificate,
    resolve_worker_certificate,
    revoke_worker_certificate,
    set_worker_status,
)

NOW = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)
FINGERPRINT = "a" * 64


@pytest.fixture
def connection():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    initialize_worker_identity_schema(db)
    yield db
    db.close()


def add_worker(db):
    register_worker(db, "worker-a", "ci-ephemeral", ["public-web-github-read"], "admin", now=NOW)
    register_worker_certificate(
        db, "worker-a", FINGERPRINT, NOW - timedelta(minutes=1),
        NOW + timedelta(minutes=14), now=NOW,
    )


def test_register_and_resolve_active_certificate(connection):
    add_worker(connection)
    result = resolve_worker_certificate(connection, FINGERPRINT, now=NOW)
    assert result.worker_id == "worker-a"
    assert result.pool == "ci-ephemeral"
    assert result.allowed_capability_packs == ("public-web-github-read",)


def test_unknown_certificate_and_worker_are_rejected(connection):
    with pytest.raises(WorkerIdentityError, match="unknown or revoked"):
        resolve_worker_certificate(connection, FINGERPRINT, now=NOW)
    with pytest.raises(WorkerIdentityError, match="not registered and active"):
        register_worker_certificate(
            connection, "missing", FINGERPRINT, NOW, NOW + timedelta(minutes=5), now=NOW
        )


@pytest.mark.parametrize("worker_id", ["Worker-A", "../worker", "worker/a", "", "x" * 129])
def test_noncanonical_worker_ids_are_rejected(connection, worker_id):
    with pytest.raises(WorkerIdentityError, match="canonical lowercase ASCII"):
        register_worker(connection, worker_id, "pool-a", [], "admin", now=NOW)


def test_certificate_fingerprint_and_lifetime_are_bounded(connection):
    register_worker(connection, "worker-a", "pool-a", [], "admin", now=NOW)
    with pytest.raises(WorkerIdentityError, match="lowercase SHA-256"):
        register_worker_certificate(connection, "worker-a", "A" * 64, NOW, NOW + timedelta(minutes=5), now=NOW)
    with pytest.raises(WorkerIdentityError, match="no longer than 15 minutes"):
        register_worker_certificate(connection, "worker-a", FINGERPRINT, NOW, NOW + timedelta(minutes=16), now=NOW)


def test_certificate_validity_boundaries_are_enforced(connection):
    add_worker(connection)
    with pytest.raises(WorkerIdentityError, match="validity window"):
        resolve_worker_certificate(connection, FINGERPRINT, now=NOW + timedelta(minutes=14))
    with pytest.raises(WorkerIdentityError, match="validity window"):
        resolve_worker_certificate(connection, FINGERPRINT, now=NOW - timedelta(minutes=1, seconds=1))


def test_certificate_revocation_is_immediate_and_terminal(connection):
    add_worker(connection)
    revoke_worker_certificate(connection, FINGERPRINT, now=NOW)
    with pytest.raises(WorkerIdentityError, match="unknown or revoked"):
        resolve_worker_certificate(connection, FINGERPRINT, now=NOW)
    revoke_worker_certificate(connection, FINGERPRINT, now=NOW)


def test_worker_suspension_and_revocation_fence_certificates(connection):
    add_worker(connection)
    set_worker_status(connection, "worker-a", "suspended", now=NOW)
    with pytest.raises(WorkerIdentityError, match="not active"):
        resolve_worker_certificate(connection, FINGERPRINT, now=NOW)
    set_worker_status(connection, "worker-a", "active", now=NOW + timedelta(seconds=1))
    assert resolve_worker_certificate(connection, FINGERPRINT, now=NOW + timedelta(seconds=1)).worker_id == "worker-a"
    set_worker_status(connection, "worker-a", "revoked", now=NOW + timedelta(seconds=2))
    with pytest.raises(WorkerIdentityError, match="unknown or revoked"):
        resolve_worker_certificate(connection, FINGERPRINT, now=NOW + timedelta(seconds=2))
    with pytest.raises(WorkerIdentityError, match="terminal"):
        set_worker_status(connection, "worker-a", "active", now=NOW + timedelta(seconds=3))


def test_certificate_fingerprint_cannot_be_registered_to_two_workers(connection):
    add_worker(connection)
    register_worker(connection, "worker-b", "pool-b", [], "admin", now=NOW)
    with pytest.raises(sqlite3.IntegrityError):
        register_worker_certificate(
            connection, "worker-b", FINGERPRINT, NOW, NOW + timedelta(minutes=5), now=NOW
        )


def test_registry_audit_events_are_append_only(connection):
    add_worker(connection)
    row = connection.execute(
        "SELECT id FROM omega_worker_identity_events LIMIT 1"
    ).fetchone()
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        connection.execute(
            "UPDATE omega_worker_identity_events SET event_type='tampered' WHERE id=?", (row["id"],)
        )
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        connection.execute("DELETE FROM omega_worker_identity_events WHERE id=?", (row["id"],))


def test_registry_rejects_naive_clock_and_invalid_pack_names(connection):
    with pytest.raises(WorkerIdentityError, match="timezone-aware"):
        register_worker(connection, "worker-a", "pool-a", [], "admin", now=datetime(2027, 1, 2, 12, 0))
    with pytest.raises(WorkerIdentityError, match="unique canonical"):
        register_worker(connection, "worker-a", "pool-a", ["Bad Pack"], "admin", now=NOW)



def test_revoking_worker_revokes_all_registered_certificates(connection):
    add_worker(connection)
    set_worker_status(connection, "worker-a", "revoked", now=NOW)
    row = connection.execute(
        "SELECT status, revoked_at FROM omega_worker_certificates WHERE fingerprint_sha256=?",
        (FINGERPRINT,),
    ).fetchone()
    assert row["status"] == "revoked"
    assert row["revoked_at"] is not None
    with pytest.raises(WorkerIdentityError, match="unknown or revoked"):
        resolve_worker_certificate(connection, FINGERPRINT, now=NOW)


def test_identity_registry_rejects_malformed_worker_ids_and_status_types(connection):
    register_worker(connection, "worker-a", "pool-a", [], "admin", now=NOW)
    with pytest.raises(WorkerIdentityError, match="canonical lowercase ASCII"):
        register_worker_certificate(
            connection, "../worker", FINGERPRINT, NOW, NOW + timedelta(minutes=5), now=NOW
        )
    with pytest.raises(WorkerIdentityError, match="canonical lowercase ASCII"):
        set_worker_status(connection, "../worker", "suspended", now=NOW)
    with pytest.raises(WorkerIdentityError, match="Unknown worker status"):
        set_worker_status(connection, "worker-a", [], now=NOW)
