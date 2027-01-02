from __future__ import annotations

import json
import hashlib
import os
import re
import secrets
import sqlite3
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field, HttpUrl

from app import discovery, intelligence, evaluation, free_policy, install_plan
from app.migrations import MIGRATIONS, migrate_database
from worker.archive_extraction import extract_verified_source_archive
from worker.archive_verification import verify_source_archive
from worker.snapshot_manifest_verification import verify_agent_reach_snapshot_manifest
from worker.vault_archive import download_vault_archive, VaultArchiveDownloadError
from worker.job_signing import (
    WorkerJobSigningError,
    sign_worker_job,
    signed_worker_job_envelope_dict,
)

APP_VERSION = "0.2.0"
DB_PATH = Path(os.getenv("OMEGA_HUB_DB", "./data/omega_hub.db"))
VAULT_CATALOG_PATH = Path(__file__).resolve().parent.parent / "vault" / "catalog.json"
AGENT_REACH_MANIFEST_PATH = Path(__file__).resolve().parent.parent / "integrations" / "agent_reach" / "capability-manifest.json"
REPOSITORY_STATES = {"candidate", "under_review", "approved", "installed", "validated", "disabled", "failed", "retired"}
CAPABILITY_STATES = {"candidate", "under_review", "approved", "installed", "validated", "disabled", "failed", "retired"}


def require_admin(x_omega_admin_key: str | None = Header(default=None)) -> None:
    """Protect administrative operations; production fails closed without a configured key."""
    expected = os.getenv("OMEGA_HUB_ADMIN_API_KEY")
    production = os.getenv("OMEGA_HUB_ENV", "").lower() == "production"
    if not expected:
        if production:
            raise HTTPException(status_code=503, detail="Administrative API is disabled: configure OMEGA_HUB_ADMIN_API_KEY")
        return
    if not x_omega_admin_key or not secrets.compare_digest(x_omega_admin_key, expected):
        raise HTTPException(status_code=401, detail="Valid X-Omega-Admin-Key header required")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def db() -> Iterator[sqlite3.Connection]:
    connection = connect()
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database() -> None:
    """Apply all versioned SQLite migrations before serving application traffic."""
    with db() as connection:
        migrate_database(connection)


def record_installation_job_event(
    connection: sqlite3.Connection,
    job_id: str,
    event_type: str,
    detail: dict[str, Any] | None = None,
) -> None:
    """Append an immutable lifecycle event; never stores credentials or payloads."""
    connection.execute(
        "INSERT INTO installation_job_events (id,job_id,event_type,detail_json,created_at) VALUES (?,?,?,?,?)",
        (str(uuid.uuid4()), job_id, event_type, json.dumps(detail or {}, sort_keys=True), utc_now()),
    )


def audit(connection: sqlite3.Connection, event_type: str, subject_type: str, subject_id: str, detail: dict[str, Any] | None = None) -> None:
    connection.execute(
        "INSERT INTO audit_events (id,event_type,subject_type,subject_id,detail_json,created_at) VALUES (?,?,?,?,?,?)",
        (str(uuid.uuid4()), event_type, subject_type, subject_id, json.dumps(detail or {}, sort_keys=True), utc_now()),
    )


class RepositoryCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=160)
    source_url: HttpUrl
    description: str = Field(default="", max_length=4000)
    license: str | None = Field(default=None, max_length=120)
    default_branch: str | None = Field(default=None, max_length=120)


class RepositoryOut(BaseModel):
    id: str
    name: str
    source_url: str
    description: str
    license: str | None
    default_branch: str | None
    state: str
    evaluation: dict[str, Any]
    created_at: str
    updated_at: str


class ReviewDecisionCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    source_revision: str = Field(pattern=r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
    decision: str = Field(pattern=r"^(?:approve|reject|request_changes)$")
    reviewer: str = Field(min_length=2, max_length=160)
    rationale: str = Field(min_length=10, max_length=4000)


class ReviewDecisionOut(BaseModel):
    id: str
    repository_id: str
    source_revision: str
    decision: str
    reviewer: str
    rationale: str
    created_at: str


class InstallationJobCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    source_revision: str = Field(pattern=r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
    requested_by: str = Field(min_length=2, max_length=160)


class InstallationJobOut(BaseModel):
    id: str
    repository_id: str
    source_revision: str
    review_decision_id: str
    status: str
    requested_by: str
    created_at: str
    updated_at: str


class CapabilityCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=160)
    version: str = Field(min_length=1, max_length=80)
    summary: str = Field(default="", max_length=4000)
    repository_id: str | None = None
    contract: dict[str, Any] = Field(default_factory=dict)


class CapabilityOut(BaseModel):
    id: str
    name: str
    version: str
    summary: str
    repository_id: str | None
    state: str
    contract: dict[str, Any]
    created_at: str
    updated_at: str


def repository_out(row: sqlite3.Row) -> RepositoryOut:
    return RepositoryOut(
        id=row["id"], name=row["name"], source_url=row["source_url"],
        description=row["description"], license=row["license"],
        default_branch=row["default_branch"], state=row["state"],
        evaluation=json.loads(row["evaluation_json"]),
        created_at=row["created_at"], updated_at=row["updated_at"],
    )


def capability_out(row: sqlite3.Row) -> CapabilityOut:
    return CapabilityOut(
        id=row["id"], name=row["name"], version=row["version"],
        summary=row["summary"], repository_id=row["repository_id"],
        state=row["state"], contract=json.loads(row["contract_json"]),
        created_at=row["created_at"], updated_at=row["updated_at"],
    )


app = FastAPI(
    title="OMEGA AI HUB API",
    description="Repository discovery, policy review, independent-vault verification, and installation-job queue. Source execution and capability runtime are not enabled.",
    version=APP_VERSION,
)


@app.on_event("startup")
def startup() -> None:
    initialize_database()


@app.get("/health/live")
def health_live() -> dict[str, str]:
    """Liveness probe: confirms the API process is serving requests."""
    return {"status": "ok", "version": APP_VERSION}


@app.get("/health/ready")
def health_ready() -> dict[str, str]:
    """Readiness probe: checks database schema and required packaged assets."""
    if not VAULT_CATALOG_PATH.is_file() or not AGENT_REACH_MANIFEST_PATH.is_file():
        raise HTTPException(status_code=503, detail="Required OMEGA vault or capability assets are unavailable")
    try:
        with db() as connection:
            row = connection.execute("SELECT MAX(version) AS version FROM omega_schema_migrations").fetchone()
            if row is None or row["version"] != len(MIGRATIONS):
                raise HTTPException(status_code=503, detail="Database schema is not at the current migration version")
            connection.execute("SELECT 1").fetchone()
    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Database readiness check failed") from exc
    return {"status": "ready", "version": APP_VERSION}


@app.get("/v1/vault/sources")
def list_vault_sources() -> dict[str, Any]:
    """Expose safe snapshot status and provenance metadata; never exposes credentials."""
    try:
        catalog = json.loads(VAULT_CATALOG_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=503, detail="OMEGA vault catalog is unavailable or invalid") from exc
    sources = catalog.get("sources")
    if not isinstance(sources, list):
        raise HTTPException(status_code=503, detail="OMEGA vault catalog has an invalid sources collection")

    owner = catalog.get("owner")
    if not isinstance(owner, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,39}", owner):
        raise HTTPException(status_code=503, detail="OMEGA vault catalog has an invalid owner")

    public_sources = []
    for item in sources:
        if not isinstance(item, dict):
            continue
        destination = item.get("destination_repository")
        destination_parts = destination.split("/", 1) if isinstance(destination, str) else []
        digest = item.get("source_archive_sha256")
        snapshot_verified = (
            item.get("copy_status") == "snapshot_verified"
            and item.get("upstream_sync") is False
            and len(destination_parts) == 2
            and destination_parts[0].casefold() == owner.casefold()
            and bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", destination_parts[1]))
            and isinstance(digest, str)
            and bool(re.fullmatch(r"[0-9a-fA-F]{64}", digest))
            and bool(re.fullmatch(r"[0-9a-fA-F]{40}", str(item.get("source_commit", ""))))
        )
        public_sources.append({
            "id": item.get("id"),
            "name": item.get("name"),
            "upstream_repository": item.get("upstream_repository"),
            "source_commit": item.get("source_commit"),
            "license_spdx": item.get("license_spdx"),
            "destination_repository": destination,
            "copy_status": item.get("copy_status"),
            "upstream_sync": item.get("upstream_sync"),
            "snapshot_verified": snapshot_verified,
            "source_archive_sha256": digest,
            "copied_at": item.get("copied_at"),
        })
    verified = sum(1 for item in public_sources if item["snapshot_verified"])
    return {
        "owner": catalog.get("owner"),
        "policy": "standalone snapshots; upstream synchronization disabled",
        "summary": {
            "total": len(public_sources),
            "verified_snapshots": verified,
            "pending_or_deferred": len(public_sources) - verified,
        },
        "sources": public_sources,
    }


@app.get("/health")
def health() -> dict[str, str]:
    try:
        with db() as connection:
            connection.execute("SELECT 1").fetchone()
        return {"status": "ok", "database": "ok", "version": APP_VERSION}
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Database unavailable") from exc


@app.get("/v1/discovery/github/search")
def github_repository_search(
    query: str = Query(min_length=2, max_length=180),
    limit: int = Query(default=10, ge=1, le=30),
) -> dict[str, Any]:
    """Search public GitHub repository metadata. This endpoint never clones or executes code."""
    normalized_query = query.strip()
    if len(normalized_query) < 2:
        raise HTTPException(status_code=422, detail="Search query must contain at least two non-space characters")
    return discovery.search_github_repositories(normalized_query, limit)


@app.get("/v1/discovery/github/evaluate")
def github_repository_evaluation(url: str = Query(min_length=1, max_length=500)) -> dict[str, Any]:
    """Return transparent metadata-only maintenance signals; this is not approval or a security verdict."""
    analyzed = intelligence.analyze_github_repository(url)
    assessment = evaluation.evaluate_repository_metadata(analyzed.get("repository", {}))
    free_policy_assessment = free_policy.evaluate_free_self_hosted_policy(
        analyzed.get("repository", {}),
        analyzed.get("readme_text"),
        analyzed.get("readme_evidence", {}).get("status") == "read",
    )
    return {
        "repository": analyzed.get("repository"),
        "source_revision": analyzed.get("source_revision"),
        "maintenance_assessment": assessment,
        "free_self_hosted_policy": free_policy_assessment,
        "readme_evidence": analyzed.get("readme_evidence"),
        "analysis_evidence": {
            "manifest_count": len(analyzed.get("manifest_evidence", [])),
            "dependency_count": analyzed.get("dependency_count", 0),
            "recommendation": analyzed.get("recommendation"),
        },
    }


@app.get("/v1/discovery/github/install-plan")
def github_repository_install_plan(url: str = Query(min_length=1, max_length=500)) -> dict[str, Any]:
    """Build a pinned, non-executable installation preflight from supported root manifests."""
    analyzed = intelligence.analyze_github_repository(url)
    policy = free_policy.evaluate_free_self_hosted_policy(
        analyzed.get("repository", {}),
        analyzed.get("readme_text"),
        analyzed.get("readme_evidence", {}).get("status") == "read",
    )
    plan = install_plan.build_install_plan(analyzed)
    return {
        "repository": analyzed.get("repository"),
        "source_revision": analyzed.get("source_revision"),
        "free_self_hosted_policy": policy,
        "installation_preflight": plan,
        "approval_or_execution_granted": False,
    }


@app.get("/v1/discovery/github/inspect")
def github_repository_inspection(url: str = Query(min_length=1, max_length=500)) -> dict[str, Any]:
    """Inspect GitHub metadata and root filenames without downloading or executing project code."""
    return discovery.inspect_github_repository(url)


@app.get("/v1/discovery/github/analyze")
def github_repository_analysis(url: str = Query(min_length=1, max_length=500)) -> dict[str, Any]:
    """Resolve an immutable source revision and inspect bounded root manifests without executing code."""
    return intelligence.analyze_github_repository(url)


@app.post("/v1/repositories", response_model=RepositoryOut, status_code=status.HTTP_201_CREATED)
def create_repository(payload: RepositoryCreate, _: None = Depends(require_admin)) -> RepositoryOut:
    now, repository_id = utc_now(), str(uuid.uuid4())
    with db() as connection:
        try:
            connection.execute(
                """INSERT INTO repositories
                (id,name,source_url,description,license,default_branch,state,evaluation_json,created_at,updated_at)
                VALUES (?,?,?,?,?,?,'candidate','{}',?,?)""",
                (repository_id, payload.name, str(payload.source_url), payload.description,
                 payload.license, payload.default_branch, now, now),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="Repository URL already registered") from exc
        audit(connection, "repository.registered", "repository", repository_id, {"state": "candidate"})
        row = connection.execute("SELECT * FROM repositories WHERE id=?", (repository_id,)).fetchone()
        return repository_out(row)


@app.post("/v1/discovery/github/import", response_model=RepositoryOut, status_code=status.HTTP_201_CREATED)
def import_github_candidate(url: str = Query(min_length=1, max_length=500), _: None = Depends(require_admin)) -> RepositoryOut:
    """Inspect and register a GitHub project as an unapproved candidate; never installs or executes it."""
    inspected = discovery.inspect_github_repository(url)
    source_url = inspected.get("html_url")
    if not source_url:
        raise HTTPException(status_code=502, detail="GitHub inspection returned no canonical repository URL")
    now, repository_id = utc_now(), str(uuid.uuid4())
    with db() as connection:
        try:
            connection.execute(
                """INSERT INTO repositories
                (id,name,source_url,description,license,default_branch,state,evaluation_json,created_at,updated_at)
                VALUES (?,?,?,?,?,?,'candidate',?,?,?)""",
                (
                    repository_id,
                    inspected.get("full_name") or inspected.get("name") or "Unknown repository",
                    source_url,
                    inspected.get("description") or "",
                    inspected.get("license_spdx_id"),
                    inspected.get("default_branch"),
                    json.dumps({"discovery": inspected}, sort_keys=True),
                    now,
                    now,
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="Repository already registered") from exc
        audit(
            connection,
            "repository.imported_from_github",
            "repository",
            repository_id,
            {"state": "candidate", "source": "GitHub", "full_name": inspected.get("full_name")},
        )
        row = connection.execute("SELECT * FROM repositories WHERE id=?", (repository_id,)).fetchone()
        return repository_out(row)


@app.get("/v1/repositories", response_model=list[RepositoryOut])
def list_repositories(state: str | None = Query(default=None), limit: int = Query(default=50, ge=1, le=200)) -> list[RepositoryOut]:
    if state and state not in REPOSITORY_STATES:
        raise HTTPException(status_code=400, detail="Unknown repository state")
    with db() as connection:
        if state:
            rows = connection.execute("SELECT * FROM repositories WHERE state=? ORDER BY created_at DESC LIMIT ?", (state, limit)).fetchall()
        else:
            rows = connection.execute("SELECT * FROM repositories ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [repository_out(row) for row in rows]


@app.post("/v1/repositories/{repository_id}/review-decisions", response_model=ReviewDecisionOut, status_code=status.HTTP_201_CREATED)
def create_review_decision(
    repository_id: str,
    payload: ReviewDecisionCreate,
    _: None = Depends(require_admin),
) -> ReviewDecisionOut:
    """Append an immutable review decision tied to one exact source revision."""
    now, decision_id = utc_now(), str(uuid.uuid4())
    next_state = {"approve": "approved", "reject": "disabled", "request_changes": "under_review"}[payload.decision]
    revision = payload.source_revision.lower()
    with db() as connection:
        repository = connection.execute(
            "SELECT id, source_url FROM repositories WHERE id=?", (repository_id,)
        ).fetchone()
        if repository is None:
            raise HTTPException(status_code=404, detail="Repository not found")
        intelligence.verify_github_commit_revision(repository["source_url"], revision)
        if payload.decision == "approve":
            pinned_analysis = intelligence.analyze_github_repository(repository["source_url"], revision=revision)
            free_policy_result = free_policy.evaluate_free_self_hosted_policy(
                pinned_analysis.get("repository", {}),
                pinned_analysis.get("readme_text"),
                pinned_analysis.get("readme_evidence", {}).get("status") == "read",
            )
            if not free_policy_result["eligible_for_free_catalogue"]:
                raise HTTPException(
                    status_code=409,
                    detail={
                        "message": "This revision does not meet OMEGA's free/self-hosted catalogue policy.",
                        "free_self_hosted_policy": free_policy_result,
                    },
                )
        connection.execute(
            """INSERT INTO review_decisions
            (id,repository_id,source_revision,decision,reviewer,rationale,created_at)
            VALUES (?,?,?,?,?,?,?)""",
            (decision_id, repository_id, revision, payload.decision,
             payload.reviewer, payload.rationale, now),
        )
        if payload.decision != "approve":
            queued_jobs = connection.execute(
                """SELECT id FROM installation_jobs
                   WHERE repository_id=? AND source_revision=? AND status='queued'""",
                (repository_id, revision),
            ).fetchall()
            connection.execute(
                """UPDATE installation_jobs SET status='cancelled', updated_at=?
                   WHERE repository_id=? AND source_revision=? AND status='queued'""",
                (now, repository_id, revision),
            )
            for queued_job in queued_jobs:
                record_installation_job_event(connection, queued_job["id"], "cancelled_by_review", {
                    "review_decision_id": decision_id,
                    "reason": payload.decision,
                })
                audit(connection, "installation_job.cancelled_by_review", "installation_job", queued_job["id"], {
                    "repository_id": repository_id,
                    "source_revision": revision,
                    "review_decision_id": decision_id,
                    "reason": payload.decision,
                })
                # Fence any active lease in the same transaction as the review
                # revocation. The worker must still acknowledge cooperative stop;
                # a request is not represented as a completed termination.
                lease = connection.execute(
                    "SELECT state, generation FROM worker_leases WHERE job_id=?",
                    (queued_job["id"],),
                ).fetchone()
                if lease is not None:
                    if lease["state"] in {"claimed", "building", "scanning", "testing"}:
                        connection.execute(
                            "UPDATE worker_leases SET cancellation_requested=1, updated_at=? WHERE job_id=?",
                            (now, queued_job["id"]),
                        )
                        lease_event = "cancellation_requested_by_review"
                    elif lease["state"] == "queued":
                        connection.execute(
                            """UPDATE worker_leases
                               SET state='cancelled', cancellation_requested=1,
                                   token_sha256=NULL, worker_id=NULL,
                                   lease_expires_at=NULL, updated_at=?
                               WHERE job_id=? AND state='queued'""",
                            (now, queued_job["id"]),
                        )
                        lease_event = "cancelled_before_claim_by_review"
                    else:
                        lease_event = None
                    if lease_event is not None:
                        connection.execute(
                            """INSERT INTO worker_lease_events
                               (id,job_id,event_type,detail_json,created_at)
                               VALUES (?,?,?,?,?)""",
                            (
                                str(uuid.uuid4()), queued_job["id"], lease_event,
                                json.dumps({
                                    "review_decision_id": decision_id,
                                    "reason": payload.decision,
                                    "generation": lease["generation"],
                                }, sort_keys=True),
                                now,
                            ),
                        )
        connection.execute(
            "UPDATE repositories SET state=?, updated_at=? WHERE id=?",
            (next_state, now, repository_id),
        )
        audit(connection, "repository.review_decided", "repository", repository_id, {
            "decision_id": decision_id,
            "decision": payload.decision,
            "source_revision": revision,
            "reviewer": payload.reviewer,
            "new_state": next_state,
        })
        return ReviewDecisionOut(
            id=decision_id, repository_id=repository_id, source_revision=revision,
            decision=payload.decision, reviewer=payload.reviewer,
            rationale=payload.rationale, created_at=now,
        )


@app.get("/v1/repositories/{repository_id}/review-decisions", response_model=list[ReviewDecisionOut])
def list_review_decisions(
    repository_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    _: None = Depends(require_admin),
) -> list[ReviewDecisionOut]:
    with db() as connection:
        if connection.execute("SELECT 1 FROM repositories WHERE id=?", (repository_id,)).fetchone() is None:
            raise HTTPException(status_code=404, detail="Repository not found")
        rows = connection.execute(
            "SELECT * FROM review_decisions WHERE repository_id=? ORDER BY created_at ASC, rowid ASC LIMIT ?",
            (repository_id, limit),
        ).fetchall()
        return [ReviewDecisionOut(**dict(row)) for row in rows]


@app.get("/v1/repositories/{repository_id}", response_model=RepositoryOut)
def get_repository(repository_id: str) -> RepositoryOut:
    with db() as connection:
        row = connection.execute("SELECT * FROM repositories WHERE id=?", (repository_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Repository not found")
        return repository_out(row)



def verify_independent_vault_snapshot(source_url: str, revision: str) -> dict[str, Any]:
    """Require an exact immutable OMEGA-owned vault commit for Agent Reach."""
    try:
        catalog = json.loads(VAULT_CATALOG_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=503, detail="OMEGA vault catalog is unavailable or invalid") from exc

    def canonical(url: str) -> str:
        value = url.strip().rstrip("/")
        return (value[:-4] if value.endswith(".git") else value).lower()

    owner = catalog.get("owner")
    if not isinstance(owner, str) or not owner.strip():
        raise HTTPException(status_code=503, detail="OMEGA vault catalog has no valid owner")
    match = next((
        item for item in catalog.get("sources", [])
        if isinstance(item, dict)
        and canonical(str(item.get("upstream_url", ""))) == canonical(source_url)
    ), None)
    if match is None:
        raise HTTPException(status_code=409, detail="Installation blocked: repository has no approved OMEGA vault entry")

    destination = match.get("destination_repository")
    destination_owner = destination.split("/", 1)[0] if isinstance(destination, str) and "/" in destination else None
    vault_commit = match.get("vault_commit")
    if (
        match.get("copy_status") != "snapshot_verified"
        or str(match.get("source_commit", "")).lower() != revision.lower()
        or match.get("upstream_sync") is not False
        or destination_owner is None
        or destination_owner.casefold() != owner.casefold()
        or destination != "ukaeke-stack/omega-vault-agent-reach"
        or not isinstance(vault_commit, str)
        or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", vault_commit)
    ):
        raise HTTPException(
            status_code=409,
            detail="Installation blocked: this worker supports only the exact verified Agent Reach vault snapshot",
        )
    return {
        "destination_repository": destination,
        "vault_commit": vault_commit,
        "source_commit": revision.lower(),
        "upstream_sync": False,
    }


def _worker_signing_material() -> tuple[str, bytes]:
    key_id = os.getenv("OMEGA_WORKER_SIGNING_KEY_ID", "")
    key_path = Path(os.getenv("OMEGA_WORKER_SIGNING_PRIVATE_KEY_FILE", ""))
    if (
        not key_id or not key_id.isascii() or not 1 <= len(key_id) <= 128
        or key_path.is_symlink() or not key_path.is_file()
    ):
        raise HTTPException(status_code=503, detail="Worker job signing key is not provisioned")
    try:
        if os.name == "posix" and key_path.stat().st_mode & 0o077:
            raise HTTPException(status_code=503, detail="Worker signing key file permissions are too broad")
        private_key = key_path.read_bytes()
    except OSError as exc:
        raise HTTPException(status_code=503, detail="Worker job signing key is unavailable") from exc
    if not private_key or len(private_key) > 16_384:
        raise HTTPException(status_code=503, detail="Worker job signing key is invalid")
    return key_id, private_key


def _prepare_agent_reach_job_artifacts(
    repository: sqlite3.Row,
    revision: str,
    review_decision_id: str,
    job_id: str,
    now: datetime,
) -> tuple[dict[str, Any], bytes, str]:
    key_id, signing_key = _worker_signing_material()
    snapshot = verify_independent_vault_snapshot(repository["source_url"], revision)
    try:
        downloaded = download_vault_archive(
            snapshot["destination_repository"], snapshot["vault_commit"]
        )
        verified_archive = verify_source_archive(
            downloaded.archive_bytes, downloaded.sha256
        )
        with tempfile.TemporaryDirectory(prefix="omega-vault-verify-") as temporary:
            source_root = extract_verified_source_archive(
                downloaded.archive_bytes,
                downloaded.sha256,
                Path(temporary) / "source",
                verified=verified_archive,
            )
            verify_agent_reach_snapshot_manifest(
                source_root,
                expected_source_repository=repository["source_url"],
                expected_source_commit=revision,
            )
    except (VaultArchiveDownloadError, ValueError, OSError) as exc:
        raise HTTPException(status_code=503, detail="OMEGA vault archive failed download or integrity verification") from exc

    snapshot["source_archive_sha256"] = downloaded.sha256
    plan = {
        "capability_pack": "public-web-github-read",
        "entrypoint": "offline-python-ast-validation-v1",
        "source_read_only": True,
        "network_default": "deny",
    }
    plan_digest = hashlib.sha256(
        json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    issued_at = now.astimezone(timezone.utc)
    job = {
        "contract_version": "1.0",
        "job_id": job_id,
        "issued_at": issued_at.isoformat(),
        "expires_at": (issued_at + timedelta(hours=1)).isoformat(),
        "source": {
            "repository_id": repository["id"],
            "upstream_url": repository["source_url"].removesuffix(".git"),
            "commit_sha": revision,
            "review_decision_id": review_decision_id,
        },
        "vault_snapshot": {
            "repository": snapshot["destination_repository"],
            "commit_sha": snapshot["vault_commit"],
            "archive_sha256": downloaded.sha256,
            "upstream_sync": False,
        },
        "build": {
            "adapter": "python",
            "plan_digest": plan_digest,
            "source_read_only": True,
            "entrypoint": [
                "python", "-I", "-S", "-c",
                "import ast,pathlib; root=pathlib.Path('/workspace'); "
                "[ast.parse(p.read_text(encoding='utf-8'), filename=str(p)) "
                "for p in root.rglob('*.py') if p.is_file()]",
            ],
        },
        "limits": {
            "cpu_millicores": 1000,
            "memory_mib": 512,
            "disk_mib": 512,
            "pids": 128,
            "wall_seconds": 300,
            "max_output_mib": 10,
        },
        "network_policy": {
            "default": "deny",
            "allowlist": ["api.github.com:443", "mcp.exa.ai:443"],
            "allowed_schemes": ["https"],
            "max_redirects": 3,
            "dns_policy": "resolve_validate_pin_per_redirect",
            "reject_non_global_addresses": True,
            "proxy_mode": "disabled",
            "egress_firewall_required": True,
            "max_response_bytes": 5 * 1024 * 1024,
        },
        "policy": {
            "credential_free_test": True,
            "no_host_mounts": True,
            "no_docker_socket": True,
            "non_root": True,
            "no_cloud_metadata": True,
        },
    }
    try:
        envelope = signed_worker_job_envelope_dict(
            sign_worker_job(job, signing_key, key_id=key_id)
        )
    except WorkerJobSigningError as exc:
        raise HTTPException(status_code=503, detail="Worker job signing failed schema validation") from exc
    return snapshot, downloaded.archive_bytes, json.dumps(envelope, sort_keys=True, separators=(",", ":"))


@app.post("/v1/repositories/{repository_id}/installation-jobs", response_model=InstallationJobOut, status_code=status.HTTP_201_CREATED)
def create_installation_job(
    repository_id: str,
    payload: InstallationJobCreate,
    _: None = Depends(require_admin),
) -> InstallationJobOut:
    """Queue an approved revision with a signed job envelope and verified source archive."""
    revision = payload.source_revision.lower()
    now_dt = datetime.now(timezone.utc)
    now, job_id = now_dt.isoformat(), str(uuid.uuid4())
    with db() as connection:
        repository = connection.execute(
            "SELECT id, source_url FROM repositories WHERE id=?", (repository_id,)
        ).fetchone()
        if repository is None:
            raise HTTPException(status_code=404, detail="Repository not found")
        decision = connection.execute(
            """SELECT id, decision FROM review_decisions
               WHERE repository_id=? AND source_revision=?
               ORDER BY created_at DESC, rowid DESC LIMIT 1""",
            (repository_id, revision),
        ).fetchone()
        if decision is None or decision["decision"] != "approve":
            raise HTTPException(status_code=409, detail="The exact source revision has no latest approving review decision")
        existing = connection.execute(
            """SELECT * FROM installation_jobs
               WHERE repository_id=? AND source_revision=? AND review_decision_id=?""",
            (repository_id, revision, decision["id"]),
        ).fetchone()
        if existing is not None:
            raise HTTPException(status_code=409, detail="An installation job already exists for this approval")

        vault_snapshot, archive_bytes, signed_envelope_json = _prepare_agent_reach_job_artifacts(
            repository, revision, decision["id"], job_id, now_dt
        )
        connection.execute(
            """INSERT INTO installation_jobs
               (id,repository_id,source_revision,review_decision_id,status,requested_by,created_at,updated_at)
               VALUES (?,?,?,?, 'queued',?,?,?)""",
            (job_id, repository_id, revision, decision["id"], payload.requested_by, now, now),
        )
        archive_sha256 = vault_snapshot["source_archive_sha256"]
        connection.execute(
            """INSERT INTO installation_job_artifacts
               (job_id,archive_sha256,archive_bytes,signed_envelope_json,created_at)
               VALUES (?,?,?,?,?)""",
            (job_id, archive_sha256, sqlite3.Binary(archive_bytes), signed_envelope_json, now),
        )
        record_installation_job_event(connection, job_id, "queued", {
            "source_revision": revision,
            "vault_destination": vault_snapshot["destination_repository"],
            "archive_sha256": archive_sha256,
            "archive_bytes": len(archive_bytes),
            "signed_job_envelope": True,
        })
        audit(connection, "installation_job.queued", "installation_job", job_id, {
            "repository_id": repository_id,
            "source_revision": revision,
            "review_decision_id": decision["id"],
            "vault_snapshot": vault_snapshot,
            "execution_started": False,
            "signed_job_envelope": True,
            "archive_sha256": archive_sha256,
        })
        row = connection.execute("SELECT * FROM installation_jobs WHERE id=?", (job_id,)).fetchone()
        return InstallationJobOut(**dict(row))


@app.get("/v1/installation-jobs", response_model=list[InstallationJobOut])
def list_installation_jobs(
    limit: int = Query(default=100, ge=1, le=500),
    _: None = Depends(require_admin),
) -> list[InstallationJobOut]:
    with db() as connection:
        rows = connection.execute(
            "SELECT * FROM installation_jobs ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,)
        ).fetchall()
        return [InstallationJobOut(**dict(row)) for row in rows]


@app.get("/v1/installation-jobs/{job_id}/events")
def list_installation_job_events(
    job_id: str,
    limit: int = Query(default=200, ge=1, le=1000),
    _: None = Depends(require_admin),
) -> list[dict[str, Any]]:
    """Return immutable lifecycle history for one installation request."""
    with db() as connection:
        if connection.execute("SELECT 1 FROM installation_jobs WHERE id=?", (job_id,)).fetchone() is None:
            raise HTTPException(status_code=404, detail="Installation job not found")
        rows = connection.execute(
            """SELECT id, event_type, detail_json, created_at
               FROM installation_job_events
               WHERE job_id=? ORDER BY created_at ASC, rowid ASC LIMIT ?""",
            (job_id, limit),
        ).fetchall()
        return [
            {"id": row["id"], "event_type": row["event_type"],
             "detail": json.loads(row["detail_json"]), "created_at": row["created_at"]}
            for row in rows
        ]


@app.get("/v1/repositories/{repository_id}/installation-jobs", response_model=list[InstallationJobOut])
def list_repository_installation_jobs(
    repository_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    _: None = Depends(require_admin),
) -> list[InstallationJobOut]:
    with db() as connection:
        if connection.execute("SELECT 1 FROM repositories WHERE id=?", (repository_id,)).fetchone() is None:
            raise HTTPException(status_code=404, detail="Repository not found")
        rows = connection.execute(
            """SELECT * FROM installation_jobs
               WHERE repository_id=? ORDER BY created_at DESC, rowid DESC LIMIT ?""",
            (repository_id, limit),
        ).fetchall()
        return [InstallationJobOut(**dict(row)) for row in rows]


@app.post("/v1/capabilities", response_model=CapabilityOut, status_code=status.HTTP_201_CREATED)
def create_capability(payload: CapabilityCreate, _: None = Depends(require_admin)) -> CapabilityOut:
    now, capability_id = utc_now(), str(uuid.uuid4())
    with db() as connection:
        if payload.repository_id:
            exists = connection.execute("SELECT 1 FROM repositories WHERE id=?", (payload.repository_id,)).fetchone()
            if exists is None:
                raise HTTPException(status_code=404, detail="Linked repository not found")
        connection.execute(
            """INSERT INTO capabilities
            (id,name,version,summary,repository_id,state,contract_json,created_at,updated_at)
            VALUES (?,?,?,?,?,'candidate',?,?,?)""",
            (capability_id, payload.name, payload.version, payload.summary,
             payload.repository_id, json.dumps(payload.contract, sort_keys=True), now, now),
        )
        audit(connection, "capability.registered", "capability", capability_id, {"state": "candidate"})
        row = connection.execute("SELECT * FROM capabilities WHERE id=?", (capability_id,)).fetchone()
        return capability_out(row)


@app.post("/v1/capabilities/agent-reach", response_model=CapabilityOut, status_code=status.HTTP_201_CREATED)
def register_agent_reach_capability(_: None = Depends(require_admin)) -> CapabilityOut:
    """Register the reviewed public-read manifest as disabled; never approves or starts execution."""
    try:
        raw_manifest = AGENT_REACH_MANIFEST_PATH.read_bytes()
        manifest = json.loads(raw_manifest.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=503, detail="Agent Reach capability manifest is unavailable or invalid") from exc

    if not isinstance(manifest, dict):
        raise HTTPException(status_code=503, detail="Agent Reach capability manifest must be an object")
    source = manifest.get("source")
    runtime = manifest.get("runtime")
    network = manifest.get("network_policy")
    operations = manifest.get("operations")
    safe_manifest = (
        manifest.get("schema_version") == 1
        and manifest.get("capability_id") == "agent-reach-public-read"
        and manifest.get("name") == "Agent Reach Public Read"
        and manifest.get("version") == "0.1.0"
        and manifest.get("state") == "disabled"
        and manifest.get("requires_admin_approval") is True
        and manifest.get("read_only") is True
        and manifest.get("credential_free") is True
        and isinstance(source, dict)
        and source.get("upstream_repository") == "https://github.com/Panniantong/Agent-Reach"
        and source.get("upstream_commit") == "6b0b283ef90c6078ba1e49d84bfd8b1b24b05722"
        and source.get("vault_repository") == "ukaeke-stack/omega-vault-agent-reach"
        and source.get("vault_commit") == "5af4126c3dd563fcb2e6bc13ec763218510569e7"
        and source.get("package_version") == "1.6.3"
        and source.get("license") == "MIT"
        and source.get("automatic_upstream_sync") is False
        and isinstance(runtime, dict)
        and runtime.get("installed") is False
        and runtime.get("provider_calls_tested") is False
        and runtime.get("worker_api_wired") is False
        and isinstance(network, dict)
        and network.get("default") == "deny"
        and network.get("egress_firewall_required") is True
        and network.get("allowed_schemes") == ["https"]
        and network.get("dns_policy") == "resolve_validate_pin_per_redirect"
        and network.get("reject_non_global_addresses") is True
        and network.get("proxy_mode") == "disabled"
        and network.get("max_redirects") == 3
        and network.get("max_response_bytes") == 5242880
        and isinstance(network.get("allowlist"), list)
        and {(entry.get("host"), entry.get("port")) for entry in network["allowlist"] if isinstance(entry, dict)} == {
            ("api.github.com", 443), ("mcp.exa.ai", 443)
        }
        and len(network["allowlist"]) == 2
        and isinstance(operations, list)
        and len(operations) == 3
        and all(isinstance(item, dict) for item in operations)
        and [
            (item.get("id"), item.get("adapter_method"), item.get("channel"), item.get("access"))
            for item in operations
        ] == [
            ("web.search", "search_web", "web", "read"),
            ("github.search", "search_github", "github", "read"),
            ("github.read", "read_github", "github", "read"),
        ]
        and manifest.get("disabled_operations") == [
            "web.read_url", "browser", "cdp", "cookies", "sessions", "social",
            "video", "write", "publish", "install", "update", "shell",
        ]
        and manifest.get("provenance_required") == [
            "request_id", "source_repository", "source_commit", "channel",
            "operation", "retrieved_at", "adapter_version", "result_sha256",
        ]
    )
    if not safe_manifest:
        raise HTTPException(status_code=409, detail="Agent Reach manifest does not satisfy the disabled public-read registration policy")

    digest = hashlib.sha256(raw_manifest).hexdigest()
    contract = {"manifest": manifest, "manifest_sha256": digest, "execution_enabled": False}
    now, capability_id = utc_now(), str(uuid.uuid4())
    with db() as connection:
        # Serialize the check-and-insert so concurrent admin retries cannot create duplicates.
        connection.execute("BEGIN IMMEDIATE")
        existing = connection.execute(
            "SELECT * FROM capabilities WHERE name=? AND version=?",
            (manifest["name"], manifest["version"]),
        ).fetchone()
        if existing is not None:
            existing_contract = json.loads(existing["contract_json"])
            if existing["state"] != "disabled" or existing_contract.get("manifest_sha256") != digest:
                raise HTTPException(status_code=409, detail="A conflicting Agent Reach capability registration already exists")
            raise HTTPException(status_code=409, detail="Agent Reach public-read capability is already registered")
        connection.execute(
            """INSERT INTO capabilities
            (id,name,version,summary,repository_id,state,contract_json,created_at,updated_at)
            VALUES (?,?,? ,?,NULL,'disabled',?,?,?)""",
            (
                capability_id, manifest["name"], manifest["version"],
                "Credential-free, read-only public web/GitHub adapter; execution remains disabled.",
                json.dumps(contract, sort_keys=True), now, now,
            ),
        )
        audit(connection, "capability.agent_reach_registered_disabled", "capability", capability_id, {
            "state": "disabled",
            "manifest_sha256": digest,
            "execution_enabled": False,
            "runtime_installed": False,
            "provider_calls_tested": False,
            "worker_api_wired": False,
        })
        row = connection.execute("SELECT * FROM capabilities WHERE id=?", (capability_id,)).fetchone()
        return capability_out(row)


@app.get("/v1/capabilities", response_model=list[CapabilityOut])
def list_capabilities(state: str | None = Query(default=None), limit: int = Query(default=50, ge=1, le=200)) -> list[CapabilityOut]:
    if state and state not in CAPABILITY_STATES:
        raise HTTPException(status_code=400, detail="Unknown capability state")
    with db() as connection:
        if state:
            rows = connection.execute("SELECT * FROM capabilities WHERE state=? ORDER BY created_at DESC LIMIT ?", (state, limit)).fetchall()
        else:
            rows = connection.execute("SELECT * FROM capabilities ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [capability_out(row) for row in rows]


@app.get("/v1/audit-events")
def list_audit_events(limit: int = Query(default=100, ge=1, le=500), _: None = Depends(require_admin)) -> list[dict[str, Any]]:
    with db() as connection:
        rows = connection.execute("SELECT * FROM audit_events ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [
            {"id": row["id"], "event_type": row["event_type"], "subject_type": row["subject_type"],
             "subject_id": row["subject_id"], "detail": json.loads(row["detail_json"]), "created_at": row["created_at"]}
            for row in rows
        ]
