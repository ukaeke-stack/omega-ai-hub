"""Versioned, checksum-verified SQLite schema migrations for OMEGA AI HUB.

Migrations are intentionally SQLite-specific. This is a single-node schema
upgrade mechanism, not a multi-host database or worker-runtime guarantee.
"""
from __future__ import annotations

import hashlib
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone


class MigrationError(RuntimeError):
    """The database cannot be safely migrated or its history has drifted."""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    statements: tuple[str, ...]

    @property
    def checksum(self) -> str:
        payload = "\n-- statement-boundary --\n".join(s.strip() for s in self.statements)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


CORE_TABLES = {
    "repositories": {"id", "name", "source_url", "description", "license", "default_branch", "state", "evaluation_json", "created_at", "updated_at"},
    "capabilities": {"id", "name", "version", "summary", "repository_id", "state", "contract_json", "created_at", "updated_at"},
    "review_decisions": {"id", "repository_id", "source_revision", "decision", "reviewer", "rationale", "created_at"},
    "installation_jobs": {"id", "repository_id", "source_revision", "review_decision_id", "status", "requested_by", "created_at", "updated_at"},
    "installation_job_events": {"id", "job_id", "event_type", "detail_json", "created_at"},
    "audit_events": {"id", "event_type", "subject_type", "subject_id", "detail_json", "created_at"},
}

MIGRATIONS = (
    Migration(1, "core_repository_and_installation_schema", (
        """CREATE TABLE IF NOT EXISTS repositories (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, source_url TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL DEFAULT '', license TEXT, default_branch TEXT,
            state TEXT NOT NULL DEFAULT 'candidate', evaluation_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS capabilities (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, version TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '', repository_id TEXT REFERENCES repositories(id),
            state TEXT NOT NULL DEFAULT 'candidate', contract_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS review_decisions (
            id TEXT PRIMARY KEY, repository_id TEXT NOT NULL REFERENCES repositories(id),
            source_revision TEXT NOT NULL,
            decision TEXT NOT NULL CHECK (decision IN ('approve','reject','request_changes')),
            reviewer TEXT NOT NULL, rationale TEXT NOT NULL, created_at TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS idx_review_repository_created ON review_decisions(repository_id, created_at)",
        """CREATE TABLE IF NOT EXISTS installation_jobs (
            id TEXT PRIMARY KEY, repository_id TEXT NOT NULL REFERENCES repositories(id),
            source_revision TEXT NOT NULL, review_decision_id TEXT NOT NULL REFERENCES review_decisions(id),
            status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','blocked','cancelled')),
            requested_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            UNIQUE(repository_id, source_revision, review_decision_id)
        )""",
        "CREATE INDEX IF NOT EXISTS idx_installation_jobs_created ON installation_jobs(created_at, id)",
        """CREATE TABLE IF NOT EXISTS installation_job_events (
            id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES installation_jobs(id),
            event_type TEXT NOT NULL, detail_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS idx_installation_job_events ON installation_job_events(job_id, created_at, id)",
        """CREATE TRIGGER IF NOT EXISTS installation_job_events_no_update
           BEFORE UPDATE ON installation_job_events
           BEGIN SELECT RAISE(ABORT, 'installation job events are append-only'); END""",
        """CREATE TRIGGER IF NOT EXISTS installation_job_events_no_delete
           BEFORE DELETE ON installation_job_events
           BEGIN SELECT RAISE(ABORT, 'installation job events are append-only'); END""",
        """CREATE TABLE IF NOT EXISTS audit_events (
            id TEXT PRIMARY KEY, event_type TEXT NOT NULL, subject_type TEXT NOT NULL,
            subject_id TEXT NOT NULL, detail_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS idx_repositories_state ON repositories(state)",
        "CREATE INDEX IF NOT EXISTS idx_capabilities_state ON capabilities(state)",
        "CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at)",
    )),
    Migration(2, "worker_lease_tables", (
        """CREATE TABLE IF NOT EXISTS worker_leases (
            job_id TEXT PRIMARY KEY REFERENCES installation_jobs(id),
            state TEXT NOT NULL CHECK (state IN
                ('queued','claimed','building','scanning','testing','succeeded','failed','cancelled')),
            worker_id TEXT, token_sha256 TEXT,
            generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
            attempt INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
            max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 10),
            lease_expires_at TEXT,
            cancellation_requested INTEGER NOT NULL DEFAULT 0 CHECK (cancellation_requested IN (0,1)),
            updated_at TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS idx_worker_leases_claim ON worker_leases(state, lease_expires_at, updated_at)",
        """CREATE TABLE IF NOT EXISTS worker_lease_events (
            id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES installation_jobs(id),
            event_type TEXT NOT NULL, detail_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS idx_worker_lease_events_job ON worker_lease_events(job_id, created_at, id)",
        """CREATE TRIGGER IF NOT EXISTS worker_lease_events_no_update
           BEFORE UPDATE ON worker_lease_events
           BEGIN SELECT RAISE(ABORT, 'worker lease events are append-only'); END""",
        """CREATE TRIGGER IF NOT EXISTS worker_lease_events_no_delete
           BEFORE DELETE ON worker_lease_events
           BEGIN SELECT RAISE(ABORT, 'worker lease events are append-only'); END""",
    )),
    Migration(3, "worker_identity_registry_tables", (
        """CREATE TABLE IF NOT EXISTS omega_workers (
            worker_id TEXT PRIMARY KEY, pool TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('active','suspended','revoked')),
            allowed_capability_packs_json TEXT NOT NULL, registered_by TEXT NOT NULL,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS omega_worker_certificates (
            fingerprint_sha256 TEXT PRIMARY KEY,
            worker_id TEXT NOT NULL REFERENCES omega_workers(worker_id),
            not_before TEXT NOT NULL, not_after TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('active','revoked')),
            registered_at TEXT NOT NULL, revoked_at TEXT
        )""",
        "CREATE INDEX IF NOT EXISTS idx_omega_worker_certificates_worker ON omega_worker_certificates(worker_id,status)",
        """CREATE TABLE IF NOT EXISTS omega_worker_identity_events (
            id TEXT PRIMARY KEY, event_type TEXT NOT NULL, worker_id TEXT NOT NULL,
            detail_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS idx_omega_worker_identity_events_worker ON omega_worker_identity_events(worker_id,created_at,id)",
        """CREATE TRIGGER IF NOT EXISTS omega_worker_identity_events_no_update
           BEFORE UPDATE ON omega_worker_identity_events
           BEGIN SELECT RAISE(ABORT, 'worker identity events are append-only'); END""",
        """CREATE TRIGGER IF NOT EXISTS omega_worker_identity_events_no_delete
           BEFORE DELETE ON omega_worker_identity_events
           BEGIN SELECT RAISE(ABORT, 'worker identity events are append-only'); END""",
    )),
    Migration(4, "github_oidc_token_replay_protection", (
        """CREATE TABLE IF NOT EXISTS github_oidc_token_replays (
            token_id TEXT PRIMARY KEY,
            issuer TEXT NOT NULL,
            audience TEXT NOT NULL,
            repository_id TEXT NOT NULL,
            run_id TEXT NOT NULL,
            run_attempt TEXT NOT NULL,
            issued_at INTEGER NOT NULL CHECK (issued_at >= 0),
            expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
            consumed_at INTEGER NOT NULL CHECK (consumed_at >= 0),
            UNIQUE(issuer, audience, repository_id, run_id, run_attempt)
        )""",
        "CREATE INDEX IF NOT EXISTS idx_github_oidc_token_replays_expiry ON github_oidc_token_replays(expires_at)",
        """CREATE TABLE IF NOT EXISTS github_oidc_run_attempts (
            issuer TEXT NOT NULL,
            audience TEXT NOT NULL,
            repository_id TEXT NOT NULL,
            run_id TEXT NOT NULL,
            run_attempt TEXT NOT NULL,
            consumed_at INTEGER NOT NULL CHECK (consumed_at >= 0),
            PRIMARY KEY(issuer, audience, repository_id, run_id, run_attempt)
        )""",
    )),
    Migration(5, "immutable_installation_job_artifacts", (
        """CREATE TABLE IF NOT EXISTS installation_job_artifacts (
            job_id TEXT PRIMARY KEY REFERENCES installation_jobs(id),
            archive_sha256 TEXT NOT NULL CHECK (length(archive_sha256) = 64),
            archive_bytes BLOB NOT NULL CHECK (length(archive_bytes) BETWEEN 1 AND 26214400),
            signed_envelope_json TEXT NOT NULL CHECK (length(signed_envelope_json) <= 1048576),
            created_at TEXT NOT NULL
        )""",
        """CREATE TRIGGER IF NOT EXISTS installation_job_artifacts_no_update
            BEFORE UPDATE ON installation_job_artifacts
            BEGIN SELECT RAISE(ABORT, 'installation job artifacts are immutable'); END""",
        """CREATE TRIGGER IF NOT EXISTS installation_job_artifacts_no_delete
            BEFORE DELETE ON installation_job_artifacts
            BEGIN SELECT RAISE(ABORT, 'installation job artifacts are immutable'); END""",
    )),
)


def _table_names(connection: sqlite3.Connection) -> set[str]:
    return {
        row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }


def _columns(connection: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in connection.execute(f'PRAGMA table_info("{table}")').fetchall()}


def _validate_tables(connection: sqlite3.Connection, expected: dict[str, set[str]]) -> None:
    names = _table_names(connection)
    for table, required in expected.items():
        if table not in names:
            raise MigrationError(f"Required table is missing after migration: {table}")
        missing = required - _columns(connection, table)
        if missing:
            raise MigrationError(f"Table {table} is missing required columns: {', '.join(sorted(missing))}")


def _validate_existing_tables(connection: sqlite3.Connection, expected: dict[str, set[str]]) -> None:
    """Reject malformed pre-existing tables before indexes/FKs reference them."""
    names = _table_names(connection)
    for table, required in expected.items():
        if table not in names:
            continue
        missing = required - _columns(connection, table)
        if missing:
            raise MigrationError(
                f"Pre-existing table {table} is missing required columns: {', '.join(sorted(missing))}"
            )


def _legacy_core_state(connection: sqlite3.Connection) -> str:
    names = _table_names(connection)
    present = set(CORE_TABLES) & names
    if not present:
        return "empty"
    if present != set(CORE_TABLES):
        raise MigrationError(
            "Unversioned database has a partial core schema; refusing automatic adoption. "
            "Back up and inspect the database before migration."
        )
    _validate_tables(connection, CORE_TABLES)
    return "legacy"


def _record(connection: sqlite3.Connection, migration: Migration, applied_at: str) -> None:
    connection.execute(
        "INSERT INTO omega_schema_migrations(version,name,checksum,applied_at) VALUES (?,?,?,?)",
        (migration.version, migration.name, migration.checksum, applied_at),
    )



def _validate_indexes(connection: sqlite3.Connection) -> None:
    """Fail closed when any index declared by the migration history is missing."""
    expected = {
        match.group(1)
        for migration in MIGRATIONS
        for statement in migration.statements
        if (match := re.match(
            r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([A-Za-z_][A-Za-z0-9_]*)",
            statement.strip(),
            re.IGNORECASE,
        ))
    }
    present = {
        row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='index'"
        ).fetchall()
    }
    missing = expected - present
    if missing:
        raise MigrationError(
            "Required indexes are missing: " + ", ".join(sorted(missing))
        )


def migrate_database(connection: sqlite3.Connection, *, now: datetime | None = None) -> int:
    """Apply pending migrations atomically; adopt complete pre-migration schemas safely."""
    if not isinstance(connection, sqlite3.Connection):
        raise MigrationError("A SQLite connection is required")
    if connection.in_transaction:
        raise MigrationError("Migration runner requires a connection with no active transaction")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise MigrationError("Migration timestamp must be timezone-aware")
    applied_at = current.astimezone(timezone.utc).isoformat()

    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS omega_schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                checksum TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )"""
        )
        rows = connection.execute(
            "SELECT version,name,checksum FROM omega_schema_migrations ORDER BY version"
        ).fetchall()
        known = {migration.version: migration for migration in MIGRATIONS}
        recorded_versions = []
        for row in rows:
            version, name, checksum = tuple(row)
            migration = known.get(version)
            if migration is None:
                raise MigrationError(f"Database contains unknown migration version {version}")
            if name != migration.name or checksum != migration.checksum:
                raise MigrationError(f"Migration history checksum/name mismatch at version {version}")
            recorded_versions.append(version)
        if recorded_versions != list(range(1, max(recorded_versions, default=0) + 1)):
            raise MigrationError("Migration history contains a version gap or is out of order")

        applied_versions = set(recorded_versions)
        if not applied_versions:
            legacy = _legacy_core_state(connection)
            if legacy == "legacy":
                # Adopt the existing core tables without dropping or rewriting data.
                # Re-run CREATE IF NOT EXISTS statements to restore missing indexes
                # and append-only triggers from the known baseline definition.
                for statement in MIGRATIONS[0].statements:
                    connection.execute(statement)
                _validate_tables(connection, CORE_TABLES)
                _record(connection, MIGRATIONS[0], applied_at)
                applied_versions.add(1)

        for migration in MIGRATIONS:
            if migration.version in applied_versions:
                continue
            if migration.version > 1 and migration.version - 1 not in applied_versions:
                raise MigrationError(f"Migration sequence has a gap before version {migration.version}")
            if migration.version == 2:
                _validate_existing_tables(connection, {
                    "worker_leases": {"job_id", "state", "worker_id", "token_sha256", "generation", "attempt", "max_attempts", "lease_expires_at", "cancellation_requested", "updated_at"},
                    "worker_lease_events": {"id", "job_id", "event_type", "detail_json", "created_at"},
                })
            elif migration.version == 3:
                _validate_existing_tables(connection, {
                    "omega_workers": {"worker_id", "pool", "status", "allowed_capability_packs_json", "registered_by", "created_at", "updated_at"},
                    "omega_worker_certificates": {"fingerprint_sha256", "worker_id", "not_before", "not_after", "status", "registered_at", "revoked_at"},
                    "omega_worker_identity_events": {"id", "event_type", "worker_id", "detail_json", "created_at"},
                })
            for statement in migration.statements:
                connection.execute(statement)
            if migration.version == 1:
                _validate_tables(connection, CORE_TABLES)
            elif migration.version == 2:
                _validate_tables(connection, {
                    "worker_leases": {"job_id", "state", "worker_id", "token_sha256", "generation", "attempt", "max_attempts", "lease_expires_at", "cancellation_requested", "updated_at"},
                    "worker_lease_events": {"id", "job_id", "event_type", "detail_json", "created_at"},
                })
            elif migration.version == 3:
                _validate_tables(connection, {
                    "omega_workers": {"worker_id", "pool", "status", "allowed_capability_packs_json", "registered_by", "created_at", "updated_at"},
                    "omega_worker_certificates": {"fingerprint_sha256", "worker_id", "not_before", "not_after", "status", "registered_at", "revoked_at"},
                    "omega_worker_identity_events": {"id", "event_type", "worker_id", "detail_json", "created_at"},
                })
            elif migration.version == 4:
                _validate_tables(connection, {
                    "github_oidc_token_replays": {"token_id", "issuer", "audience", "repository_id", "run_id", "run_attempt", "issued_at", "expires_at", "consumed_at"},
                    "github_oidc_run_attempts": {"issuer", "audience", "repository_id", "run_id", "run_attempt", "consumed_at"},
                })
            elif migration.version == 5:
                _validate_tables(connection, {
                    "installation_job_artifacts": {"job_id", "archive_sha256", "archive_bytes", "signed_envelope_json", "created_at"},
                })
            _record(connection, migration, applied_at)
            applied_versions.add(migration.version)

        _validate_tables(connection, CORE_TABLES | {
            "worker_leases": {"job_id", "state", "worker_id", "token_sha256", "generation", "attempt", "max_attempts", "lease_expires_at", "cancellation_requested", "updated_at"},
            "worker_lease_events": {"id", "job_id", "event_type", "detail_json", "created_at"},
            "omega_workers": {"worker_id", "pool", "status", "allowed_capability_packs_json", "registered_by", "created_at", "updated_at"},
            "omega_worker_certificates": {"fingerprint_sha256", "worker_id", "not_before", "not_after", "status", "registered_at", "revoked_at"},
            "omega_worker_identity_events": {"id", "event_type", "worker_id", "detail_json", "created_at"},
            "github_oidc_token_replays": {"token_id", "issuer", "audience", "repository_id", "run_id", "run_attempt", "issued_at", "expires_at", "consumed_at"},
            "github_oidc_run_attempts": {"issuer", "audience", "repository_id", "run_id", "run_attempt", "consumed_at"},
            "installation_job_artifacts": {"job_id", "archive_sha256", "archive_bytes", "signed_envelope_json", "created_at"},
        })
        required_triggers = {
            "installation_job_events_no_update", "installation_job_events_no_delete",
            "worker_lease_events_no_update", "worker_lease_events_no_delete",
            "omega_worker_identity_events_no_update", "omega_worker_identity_events_no_delete",
            "installation_job_artifacts_no_update", "installation_job_artifacts_no_delete",
        }
        present_triggers = {row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger'"
        ).fetchall()}
        missing_triggers = required_triggers - present_triggers
        if missing_triggers:
            raise MigrationError("Required append-only triggers are missing: " + ", ".join(sorted(missing_triggers)))
        _validate_indexes(connection)
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    return max(applied_versions, default=0)
