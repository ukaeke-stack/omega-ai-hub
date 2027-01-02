from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

import pytest

from app.migrations import MIGRATIONS, MigrationError, migrate_database


NOW = datetime(2027, 1, 2, 13, 0, tzinfo=timezone.utc)


def connect():
    db = sqlite3.connect(":memory:", isolation_level=None)
    db.row_factory = sqlite3.Row
    return db


def test_fresh_database_applies_all_migrations_and_is_idempotent():
    db = connect()
    try:
        assert migrate_database(db, now=NOW) == 5
        first = db.execute(
            "SELECT version,name,checksum FROM omega_schema_migrations ORDER BY version"
        ).fetchall()
        assert [row["version"] for row in first] == [1, 2, 3, 4, 5]
        assert all(len(row["checksum"]) == 64 for row in first)
        assert migrate_database(db, now=NOW) == 5
        second = db.execute(
            "SELECT version,name,checksum FROM omega_schema_migrations ORDER BY version"
        ).fetchall()
        assert [tuple(row) for row in second] == [tuple(row) for row in first]
        assert db.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name LIKE '%_no_update'"
        ).fetchone()[0] == 4
    finally:
        db.close()


def test_existing_unversioned_database_is_adopted_without_losing_data():
    db = connect()
    try:
        # Simulate the complete schema produced by the previous startup initializers.
        for migration in MIGRATIONS:
            for statement in migration.statements:
                db.execute(statement)
        db.execute(
            """INSERT INTO repositories
               (id,name,source_url,description,state,evaluation_json,created_at,updated_at)
               VALUES ('repo-1','Existing','https://example.test/repo','','candidate','{}','t0','t0')"""
        )
        assert migrate_database(db, now=NOW) == 5
        row = db.execute("SELECT name FROM repositories WHERE id='repo-1'").fetchone()
        assert row["name"] == "Existing"
        assert [row[0] for row in db.execute(
            "SELECT version FROM omega_schema_migrations ORDER BY version"
        ).fetchall()] == [1, 2, 3, 4, 5]
    finally:
        db.close()


def test_legacy_core_only_database_gets_worker_migrations_without_data_loss():
    db = connect()
    try:
        for statement in MIGRATIONS[0].statements:
            db.execute(statement)
        db.execute(
            """INSERT INTO repositories
               (id,name,source_url,description,state,evaluation_json,created_at,updated_at)
               VALUES ('legacy-core','Legacy core','https://example.test/legacy','','candidate','{}','t0','t0')"""
        )
        assert migrate_database(db, now=NOW) == 5
        assert db.execute(
            "SELECT name FROM repositories WHERE id='legacy-core'"
        ).fetchone()["name"] == "Legacy core"
        assert db.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN "
            "('worker_leases','worker_lease_events','omega_workers','omega_worker_certificates','omega_worker_identity_events','github_oidc_token_replays','github_oidc_run_attempts','installation_job_artifacts')"
        ).fetchone()[0] == 8
    finally:
        db.close()


def test_partial_unversioned_core_schema_fails_closed_and_rolls_back():
    db = connect()
    try:
        db.execute("CREATE TABLE repositories (id TEXT PRIMARY KEY)")
        with pytest.raises(MigrationError, match="partial core schema"):
            migrate_database(db, now=NOW)
        assert db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='omega_schema_migrations'"
        ).fetchone() is None
    finally:
        db.close()


def test_unknown_or_modified_migration_history_is_rejected():
    db = connect()
    try:
        migrate_database(db, now=NOW)
        db.execute(
            "UPDATE omega_schema_migrations SET checksum=? WHERE version=2", ("0" * 64,)
        )
        with pytest.raises(MigrationError, match="checksum/name mismatch"):
            migrate_database(db, now=NOW)
    finally:
        db.close()


def test_missing_append_only_trigger_is_detected_as_schema_drift():
    db = connect()
    try:
        migrate_database(db, now=NOW)
        db.execute("DROP TRIGGER worker_lease_events_no_delete")
        with pytest.raises(MigrationError, match="append-only triggers are missing"):
            migrate_database(db, now=NOW)
    finally:
        db.close()



def test_missing_required_index_is_detected_as_schema_drift():
    db = connect()
    try:
        migrate_database(db, now=NOW)
        db.execute("DROP INDEX idx_worker_leases_claim")
        with pytest.raises(MigrationError, match="Required indexes are missing"):
            migrate_database(db, now=NOW)
    finally:
        db.close()



def test_failed_migration_rolls_back_new_schema_and_history():
    db = connect()
    try:
        # A pre-existing malformed table must not be silently accepted or replaced.
        db.execute("CREATE TABLE worker_leases (job_id TEXT PRIMARY KEY)")
        with pytest.raises(MigrationError, match="missing required columns"):
            migrate_database(db, now=NOW)
        names = {
            row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert "omega_schema_migrations" not in names
        assert "repositories" not in names
        assert "worker_leases" in names
    finally:
        db.close()



def test_installation_job_artifacts_are_immutable():
    db = connect()
    try:
        migrate_database(db, now=NOW)
        # Insert the minimum parent rows needed for the artifact foreign key.
        db.execute("""INSERT INTO repositories
            (id,name,source_url,description,state,evaluation_json,created_at,updated_at)
            VALUES ('r','repo','https://example.test/r','','candidate','{}','t0','t0')""")
        db.execute("""INSERT INTO review_decisions
            (id,repository_id,source_revision,decision,reviewer,rationale,created_at)
            VALUES ('d','r',?,'approve','admin','approved revision','t0')""", ("a"*40,))
        db.execute("""INSERT INTO installation_jobs
            (id,repository_id,source_revision,review_decision_id,status,requested_by,created_at,updated_at)
            VALUES ('j','r',?,'d','queued','admin','t0','t0')""", ("a"*40,))
        db.execute("""INSERT INTO installation_job_artifacts
            (job_id,archive_sha256,archive_bytes,signed_envelope_json,created_at)
            VALUES ('j',?,?,?,'t0')""", ("b"*64,b"archive","{}"))
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            db.execute("UPDATE installation_job_artifacts SET signed_envelope_json='{}' WHERE job_id='j'")
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            db.execute("DELETE FROM installation_job_artifacts WHERE job_id='j'")
    finally:
        db.close()


def test_migration_runner_rejects_active_transaction_and_naive_clock():
    db = connect()
    try:
        db.execute("BEGIN")
        with pytest.raises(MigrationError, match="no active transaction"):
            migrate_database(db, now=NOW)
        db.rollback()
        with pytest.raises(MigrationError, match="timezone-aware"):
            migrate_database(db, now=datetime(2027, 1, 2, 13, 0))
    finally:
        db.close()
