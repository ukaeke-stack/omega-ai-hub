import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from app.worker_leases import (
    LeaseError,
    acknowledge_cancellation,
    claim_next_job,
    heartbeat,
    initialize_worker_lease_schema,
    request_cancellation,
    transition_job,
)


REVISION = "a" * 40


@pytest.fixture
def connection():
    db = sqlite3.connect(":memory:", isolation_level=None)
    db.row_factory = sqlite3.Row
    db.executescript(
        """
        PRAGMA foreign_keys=ON;
        CREATE TABLE installation_jobs (
            id TEXT PRIMARY KEY, repository_id TEXT NOT NULL,
            source_revision TEXT NOT NULL, review_decision_id TEXT NOT NULL,
            status TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE review_decisions (
            id TEXT PRIMARY KEY, repository_id TEXT NOT NULL,
            source_revision TEXT NOT NULL, decision TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE installation_job_events (
            id TEXT PRIMARY KEY, job_id TEXT NOT NULL,
            event_type TEXT NOT NULL, detail_json TEXT NOT NULL
        );
        CREATE TABLE audit_events (
            id TEXT PRIMARY KEY, event_type TEXT NOT NULL,
            subject_type TEXT NOT NULL, subject_id TEXT NOT NULL,
            detail_json TEXT NOT NULL
        );
        """
    )
    initialize_worker_lease_schema(db)
    db.execute(
        "INSERT INTO review_decisions VALUES ('review-1','repo-1',?,'approve','2027-01-01T00:00:00+00:00')",
        (REVISION,),
    )
    db.execute(
        "INSERT INTO installation_jobs VALUES ('job-1','repo-1',?,'review-1','queued','2027-01-01T00:00:01+00:00')",
        (REVISION,),
    )
    db.execute(
        "INSERT INTO audit_events VALUES ('audit-1','installation_job.queued','installation_job','job-1',?)",
        (json.dumps({"vault_snapshot": {
            "destination_repository": "ukaeke-stack/omega-vault-example",
            "source_archive_sha256": "b" * 64,
            "upstream_sync": False,
        }}),),
    )
    yield db
    db.close()



def test_concurrent_claimers_cannot_claim_the_same_job(tmp_path):
    database = tmp_path / "leases.sqlite3"
    setup = sqlite3.connect(database, isolation_level=None)
    setup.row_factory = sqlite3.Row
    setup.executescript(
        """
        PRAGMA foreign_keys=ON;
        CREATE TABLE installation_jobs (
            id TEXT PRIMARY KEY, repository_id TEXT NOT NULL,
            source_revision TEXT NOT NULL, review_decision_id TEXT NOT NULL,
            status TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE review_decisions (
            id TEXT PRIMARY KEY, repository_id TEXT NOT NULL,
            source_revision TEXT NOT NULL, decision TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE installation_job_events (
            id TEXT PRIMARY KEY, job_id TEXT NOT NULL,
            event_type TEXT NOT NULL, detail_json TEXT NOT NULL
        );
        CREATE TABLE audit_events (
            id TEXT PRIMARY KEY, event_type TEXT NOT NULL,
            subject_type TEXT NOT NULL, subject_id TEXT NOT NULL,
            detail_json TEXT NOT NULL
        );
        """
    )
    initialize_worker_lease_schema(setup)
    setup.execute(
        "INSERT INTO review_decisions VALUES ('review-1','repo-1',?,'approve','2027-01-01T00:00:00+00:00')",
        (REVISION,),
    )
    setup.execute(
        "INSERT INTO installation_jobs VALUES ('job-1','repo-1',?,'review-1','queued','2027-01-01T00:00:01+00:00')",
        (REVISION,),
    )
    setup.execute(
        "INSERT INTO audit_events VALUES ('audit-1','installation_job.queued','installation_job','job-1',?)",
        (json.dumps({"vault_snapshot": {"upstream_sync": False}}),),
    )
    setup.close()

    barrier = Barrier(2)

    def claim(worker_id):
        db = sqlite3.connect(database, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            barrier.wait(timeout=5)
            return claim_next_job(db, worker_id)
        finally:
            db.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(claim, ("worker-a", "worker-b")))

    winners = [result for result in results if result is not None]
    assert len(winners) == 1
    assert winners[0].job_id == "job-1"
    check = sqlite3.connect(database)
    try:
        row = check.execute(
            "SELECT state, worker_id, generation, attempt FROM worker_leases WHERE job_id='job-1'"
        ).fetchone()
        assert row[0] == "claimed"
        assert row[1] in {"worker-a", "worker-b"}
        assert row[2] == 1
        assert row[3] == 1
    finally:
        check.close()



def test_claim_requires_persisted_signed_artifact_when_requested(connection):
    connection.execute("""CREATE TABLE installation_job_artifacts (
        job_id TEXT PRIMARY KEY, archive_sha256 TEXT NOT NULL,
        archive_bytes BLOB NOT NULL, signed_envelope_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    )""")
    assert claim_next_job(
        connection, "worker-a",
        vault_repository="ukaeke-stack/omega-vault-example",
        require_artifact=True,
    ) is None
    connection.execute(
        "INSERT INTO installation_job_artifacts VALUES ('job-1',?,?,?,'t0')",
        ("b"*64, b"archive", "{}"),
    )
    claimed = claim_next_job(
        connection, "worker-a",
        vault_repository="ukaeke-stack/omega-vault-example",
        require_artifact=True,
    )
    assert claimed is not None and claimed.job_id == "job-1"


def test_claim_can_be_restricted_to_an_exact_omega_vault_repository(connection):
    assert claim_next_job(
        connection, "worker-a", vault_repository="ukaeke-stack/omega-vault-agent-reach"
    ) is None
    claimed = claim_next_job(
        connection, "worker-b", vault_repository="ukaeke-stack/omega-vault-example"
    )
    assert claimed is not None
    assert claimed.job_id == "job-1"


def test_invalid_vault_repository_filter_is_rejected(connection):
    with pytest.raises(LeaseError, match="owner/name"):
        claim_next_job(connection, "worker-a", vault_repository="../other/repo")


def test_claim_returns_single_use_token_and_pinned_snapshot(connection):
    claimed = claim_next_job(connection, "worker-a")
    assert claimed is not None
    assert claimed.job_id == "job-1"
    assert claimed.lease_generation == 1
    assert claimed.attempt == 1
    assert claimed.vault_snapshot["destination_repository"] == "ukaeke-stack/omega-vault-example"
    stored = connection.execute("SELECT token_sha256 FROM worker_leases").fetchone()[0]
    assert claimed.lease_token != stored
    assert len(stored) == 64
    assert claim_next_job(connection, "worker-b") is None


@pytest.mark.parametrize("worker_id", ["", " ", "Worker-A", "../worker", "worker/a", "x" * 129, None, 123])
def test_claim_rejects_noncanonical_worker_identity(connection, worker_id):
    with pytest.raises(LeaseError, match="canonical lowercase ASCII"):
        claim_next_job(connection, worker_id)


def test_heartbeat_and_state_transition_require_current_lease(connection):
    claimed = claim_next_job(connection, "worker-a")
    expiry = heartbeat(connection, claimed.job_id, "worker-a", claimed.lease_token, 1)
    assert expiry > claimed.lease_expires_at
    transition_job(connection, claimed.job_id, "worker-a", claimed.lease_token, 1, "building")
    state = connection.execute("SELECT state FROM worker_leases WHERE job_id='job-1'").fetchone()[0]
    assert state == "building"


def test_wrong_worker_token_and_generation_are_rejected(connection):
    claimed = claim_next_job(connection, "worker-a")
    with pytest.raises(LeaseError):
        heartbeat(connection, claimed.job_id, "worker-b", claimed.lease_token, 1)
    with pytest.raises(LeaseError):
        heartbeat(connection, claimed.job_id, "worker-a", claimed.lease_token, 2)
    with pytest.raises(LeaseError):
        heartbeat(connection, claimed.job_id, "worker-a", "not-the-token", 1)


def test_cancellation_is_cooperative_and_blocks_heartbeat(connection):
    claimed = claim_next_job(connection, "worker-a")
    assert request_cancellation(connection, claimed.job_id, "review revoked")
    with pytest.raises(LeaseError, match="Cancellation"):
        heartbeat(connection, claimed.job_id, "worker-a", claimed.lease_token, 1)
    # Requesting cancellation is not misreported as worker termination.
    state = connection.execute("SELECT state FROM worker_leases WHERE job_id='job-1'").fetchone()[0]
    assert state == "claimed"


def test_queued_lease_cancellation_is_terminal_and_cannot_be_reclaimed(connection):
    claimed = claim_next_job(connection, "worker-a")
    connection.execute(
        """UPDATE worker_leases SET state='queued', worker_id=NULL,
           token_sha256=NULL, lease_expires_at=NULL WHERE job_id=?""",
        (claimed.job_id,),
    )

    assert request_cancellation(connection, claimed.job_id, "review revoked before retry")
    row = connection.execute(
        "SELECT state, cancellation_requested FROM worker_leases WHERE job_id=?",
        (claimed.job_id,),
    ).fetchone()
    assert row["state"] == "cancelled"
    assert row["cancellation_requested"] == 1
    assert claim_next_job(connection, "worker-b") is None
    assert connection.execute(
        "SELECT event_type FROM worker_lease_events WHERE job_id=? ORDER BY created_at DESC LIMIT 1",
        (claimed.job_id,),
    ).fetchone()[0] == "cancelled_before_claim"


def test_newer_review_decision_blocks_claim(connection):
    connection.execute(
        "INSERT INTO review_decisions VALUES ('review-2','repo-1',?,'request_changes','2027-01-01T00:00:02+00:00')",
        (REVISION,),
    )
    assert claim_next_job(connection, "worker-a") is None


def test_active_lease_is_fenced_when_review_revokes_job(connection):
    claimed = claim_next_job(connection, "worker-a")
    connection.execute(
        "INSERT INTO review_decisions VALUES ('review-2','repo-1',?,'reject','2027-01-01T00:00:02+00:00')",
        (REVISION,),
    )
    connection.execute(
        "UPDATE installation_jobs SET status='cancelled' WHERE id=?",
        (claimed.job_id,),
    )
    with pytest.raises(LeaseError, match="approval is no longer current"):
        heartbeat(connection, claimed.job_id, "worker-a", claimed.lease_token, claimed.lease_generation)
    with pytest.raises(LeaseError, match="approval is no longer current"):
        transition_job(connection, claimed.job_id, "worker-a", claimed.lease_token, claimed.lease_generation, "building")


def test_active_lease_is_fenced_by_newer_review_even_if_job_status_was_not_updated(connection):
    claimed = claim_next_job(connection, "worker-a")
    connection.execute(
        "INSERT INTO review_decisions VALUES ('review-2','repo-1',?,'approve','2027-01-01T00:00:02+00:00')",
        (REVISION,),
    )
    with pytest.raises(LeaseError, match="approval is no longer current"):
        heartbeat(connection, claimed.job_id, "worker-a", claimed.lease_token, claimed.lease_generation)


def test_worker_lease_events_are_append_only(connection):
    claimed = claim_next_job(connection, "worker-a")
    event_id = connection.execute(
        "SELECT id FROM worker_lease_events WHERE job_id=?", (claimed.job_id,)
    ).fetchone()[0]
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        connection.execute("UPDATE worker_lease_events SET event_type='tampered' WHERE id=?", (event_id,))
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        connection.execute("DELETE FROM worker_lease_events WHERE id=?", (event_id,))



def test_worker_can_acknowledge_cancellation_and_terminal_state_is_final(connection):
    claimed = claim_next_job(connection, "worker-a")
    assert request_cancellation(connection, claimed.job_id, "review revoked")
    acknowledge_cancellation(
        connection, claimed.job_id, "worker-a", claimed.lease_token, claimed.lease_generation
    )
    row = connection.execute(
        "SELECT state, token_sha256, worker_id FROM worker_leases WHERE job_id='job-1'"
    ).fetchone()
    assert row["state"] == "cancelled"
    assert row["token_sha256"] is None
    assert row["worker_id"] is None



def test_expired_lease_requeues_with_new_generation_and_rejects_old_token(connection):
    first = claim_next_job(connection, "worker-a")
    connection.execute(
        "UPDATE worker_leases SET lease_expires_at='2000-01-01T00:00:00+00:00' WHERE job_id='job-1'"
    )
    second = claim_next_job(connection, "worker-b")
    assert second is not None
    assert second.lease_generation == 2
    assert second.attempt == 2
    with pytest.raises(LeaseError):
        heartbeat(connection, first.job_id, "worker-a", first.lease_token, first.lease_generation)
    heartbeat(connection, second.job_id, "worker-b", second.lease_token, second.lease_generation)


@pytest.mark.parametrize("lease_seconds", [True, False, 14, 901, 90.0, "90", None])
def test_claim_rejects_invalid_lease_duration_types_and_bounds(connection, lease_seconds):
    with pytest.raises(LeaseError, match="Lease duration"):
        claim_next_job(connection, "worker-a", lease_seconds=lease_seconds)


@pytest.mark.parametrize("max_attempts", [True, False, 0, 11, 3.0, "3", None])
def test_claim_rejects_invalid_retry_limit_types_and_bounds(connection, max_attempts):
    with pytest.raises(LeaseError, match="max_attempts"):
        claim_next_job(connection, "worker-a", max_attempts=max_attempts)


def test_retry_limit_cannot_be_increased_on_reclaim(connection):
    claim_next_job(connection, "worker-a", max_attempts=1)
    connection.execute(
        "UPDATE worker_leases SET lease_expires_at='2000-01-01T00:00:00+00:00' WHERE job_id='job-1'"
    )
    assert claim_next_job(connection, "worker-b", max_attempts=10) is None
    row = connection.execute("SELECT state, max_attempts, attempt FROM worker_leases WHERE job_id='job-1'").fetchone()
    assert row["state"] == "failed"
    assert row["max_attempts"] == 1
    assert row["attempt"] == 1


def test_cancellation_rejects_non_text_reason(connection):
    claim_next_job(connection, "worker-a")
    with pytest.raises(LeaseError, match="reason must be text"):
        request_cancellation(connection, "job-1", None)
