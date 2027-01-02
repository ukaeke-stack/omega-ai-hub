"""Dedicated mTLS worker control API.

Serve only through worker.run_mtls_api. The server requires client certificates
and injects the actual TLS peer certificate via OMEGAMTLSHttpToolsProtocol.
"""
from __future__ import annotations

import json
import os
import sqlite3
import uuid
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from cryptography.hazmat.primitives import serialization

from worker.certificate_issuer import issue_worker_certificate, WorkerCertificateIssuanceError
from worker.identity_registry import register_worker_certificate, revoke_worker_certificate, WorkerIdentityError

from worker.job_authentication import verify_signed_worker_job
from worker.job_signing import sign_worker_job, signed_worker_job_envelope_dict, WorkerJobSigningError

from app.migrations import MIGRATIONS
from worker.control_plane import (
    acknowledge_cancellation_for_authenticated_worker,
    claim_for_authenticated_worker,
    heartbeat_for_authenticated_worker,
    transition_for_authenticated_worker,
)
from worker.identity_registry import RegisteredWorker
from worker.mtls_authentication import WorkerPeerAuthenticationError, authenticate_worker_peer
from app.worker_leases import LeaseError
from app.worker_protocol import InvalidWorkerTransition


DB_PATH = Path(os.getenv("OMEGA_HUB_DB", "./data/omega_hub.db"))
CA_CERT_PATH = Path(os.getenv("OMEGA_WORKER_CA_CERT_FILE", ""))
EXPECTED_POOL = os.getenv("OMEGA_WORKER_POOL", "ci-ephemeral")
SUPPORTED_PACK = "public-web-github-read"
app = FastAPI(title="OMEGA Worker Control API", version="0.1.0")


class LeaseMutation(BaseModel):
    lease_token: str = Field(min_length=40, max_length=128)
    lease_generation: int = Field(gt=0, le=2**31 - 1)


class CertificateRenewal(BaseModel):
    csr_pem: str = Field(min_length=100, max_length=16_384)


class TransitionMutation(LeaseMutation):
    target_state: Literal["building", "scanning", "testing", "succeeded", "failed", "cancelled"]


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH, timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def _load_ca() -> bytes:
    if not str(CA_CERT_PATH) or not CA_CERT_PATH.is_file() or CA_CERT_PATH.is_symlink():
        raise HTTPException(status_code=503, detail="Worker CA trust bundle is not configured")
    try:
        raw = CA_CERT_PATH.read_bytes()
    except OSError as exc:
        raise HTTPException(status_code=503, detail="Worker CA trust bundle is unavailable") from exc
    if not raw or len(raw) > 1_048_576:
        raise HTTPException(status_code=503, detail="Worker CA trust bundle is invalid")
    return raw


def _peer_certificate(request: Request) -> bytes:
    extensions = request.scope.get("extensions")
    tls = extensions.get("tls") if isinstance(extensions, dict) else None
    if (
        request.scope.get("scheme") != "https"
        or not isinstance(tls, dict)
        or "client_cert_error" not in tls
        or tls.get("client_cert_error") is not None
    ):
        raise HTTPException(status_code=401, detail="A verified mTLS worker certificate is required")
    chain = tls.get("client_cert_chain")
    if not isinstance(chain, (tuple, list)) or len(chain) != 1:
        raise HTTPException(status_code=401, detail="A directly CA-issued worker certificate is required")
    leaf = chain[0]
    if not isinstance(leaf, str) or not leaf.startswith("-----BEGIN CERTIFICATE-----") or len(leaf) > 32_768:
        raise HTTPException(status_code=401, detail="TLS peer certificate is malformed")
    return leaf.encode("ascii")


def _current_worker(request: Request) -> tuple[bytes, RegisteredWorker]:
    peer = _peer_certificate(request)
    ca = _load_ca()
    connection = _connect()
    try:
        version = connection.execute(
            "SELECT MAX(version) AS version FROM omega_schema_migrations"
        ).fetchone()["version"]
        if version != len(MIGRATIONS):
            raise HTTPException(status_code=503, detail="Worker database migrations are not current")
        worker = authenticate_worker_peer(
            connection, peer, ca, required_pool=EXPECTED_POOL
        )
        return peer, worker
    except WorkerPeerAuthenticationError as exc:
        raise HTTPException(status_code=401, detail="Worker peer authentication failed") from exc
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Worker database is unavailable") from exc
    finally:
        connection.close()


def _issue_attempt_envelope(stored_envelope_json: str) -> dict:
    """Re-sign a fresh one-use job ID for each lease attempt."""
    key_id = os.getenv("OMEGA_WORKER_SIGNING_KEY_ID", "")
    key_path = Path(os.getenv("OMEGA_WORKER_SIGNING_PRIVATE_KEY_FILE", ""))
    if (
        not key_id or not key_id.isascii() or not 1 <= len(key_id) <= 128
        or key_path.is_symlink() or not key_path.is_file()
    ):
        raise HTTPException(status_code=503, detail="Worker job signing key is not provisioned")
    try:
        if os.name == "posix" and key_path.stat().st_mode & 0o077:
            raise HTTPException(status_code=503, detail="Worker signing key permissions are too broad")
        private_pem = key_path.read_bytes()
        if not private_pem or len(private_pem) > 16_384:
            raise ValueError("invalid private key size")
        private_key = serialization.load_pem_private_key(private_pem, password=None)
        public_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        base = json.loads(stored_envelope_json)
        if not isinstance(base, dict) or base.get("key_id") != key_id:
            raise ValueError("stored envelope key ID does not match current signer")
        verify_signed_worker_job(base, {key_id: public_pem})
        job = dict(base["job"])
        issued_at = datetime.now(timezone.utc)
        job["job_id"] = str(uuid.uuid4())
        job["issued_at"] = issued_at.isoformat()
        job["expires_at"] = (issued_at + timedelta(hours=1)).isoformat()
        return signed_worker_job_envelope_dict(
            sign_worker_job(job, private_pem, key_id=key_id)
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Unable to issue a fresh signed worker attempt") from exc


def _pack(worker: RegisteredWorker) -> str:
    if SUPPORTED_PACK not in worker.allowed_capability_packs:
        raise HTTPException(status_code=403, detail="Worker has no enabled capability pack")
    return SUPPORTED_PACK


def _run_operation(operation):
    try:
        return operation()
    except (LeaseError, InvalidWorkerTransition, WorkerPeerAuthenticationError, WorkerIdentityError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Worker control database operation failed") from exc



@app.post("/v1/certificates/renew")
def renew_worker_certificate(payload: CertificateRenewal, request: Request):
    """Renew an active worker identity using a locally generated, proof-of-possession CSR."""
    peer, worker = _current_worker(request)
    now = datetime.now(timezone.utc)
    current_expiry = datetime.fromisoformat(worker.certificate_not_after.replace("Z", "+00:00"))
    if current_expiry - now > timedelta(minutes=10):
        raise HTTPException(status_code=409, detail="Worker certificate renewal is not yet due")
    ca_key_path = Path(os.getenv("OMEGA_WORKER_CA_PRIVATE_KEY_FILE", ""))
    if (
        ca_key_path.is_symlink()
        or not ca_key_path.is_file()
        or (os.name == "posix" and ca_key_path.stat().st_mode & 0o077)
    ):
        raise HTTPException(status_code=503, detail="Worker CA signing key is not safely provisioned")
    try:
        ca_key_pem = ca_key_path.read_bytes()
        if not ca_key_pem or len(ca_key_pem) > 16_384:
            raise ValueError("worker CA private key size is invalid")
        issued = issue_worker_certificate(
            payload.csr_pem.encode("ascii"),
            _load_ca(),
            ca_key_pem,
            worker.worker_id,
            now=now,
        )
    except (UnicodeEncodeError, OSError, ValueError, WorkerCertificateIssuanceError) as exc:
        raise HTTPException(status_code=422, detail="Worker certificate renewal request is invalid") from exc
    connection = _connect()
    try:
        _run_operation(lambda: register_worker_certificate(
            connection,
            worker.worker_id,
            issued.fingerprint_sha256,
            issued.not_before,
            issued.not_after,
            now=now,
        ))
        connection.commit()
    finally:
        connection.close()
    return {
        "certificate_pem": issued.certificate_pem.decode("ascii"),
        "fingerprint_sha256": issued.fingerprint_sha256,
        "not_before": issued.not_before.isoformat(),
        "not_after": issued.not_after.isoformat(),
    }



@app.post("/v1/certificates/activate")
def activate_worker_certificate(request: Request):
    """Revoke superseded active certificates after the worker proves its new key."""
    _, worker = _current_worker(request)
    connection = _connect()
    try:
        previous = connection.execute(
            """SELECT fingerprint_sha256 FROM omega_worker_certificates
               WHERE worker_id=? AND status='active' AND fingerprint_sha256<>?""",
            (worker.worker_id, worker.certificate_sha256),
        ).fetchall()
        now = datetime.now(timezone.utc)
        for row in previous:
            _run_operation(lambda fingerprint=row["fingerprint_sha256"]:
                revoke_worker_certificate(connection, fingerprint, now=now)
            )
        connection.commit()
        return {"worker_id": worker.worker_id, "active_certificate": worker.certificate_sha256,
                "superseded_certificates_revoked": len(previous)}
    finally:
        connection.close()


@app.get("/v1/identity")
def identity(request: Request):
    _, worker = _current_worker(request)
    return {
        "worker_id": worker.worker_id,
        "pool": worker.pool,
        "allowed_capability_packs": list(worker.allowed_capability_packs),
        "certificate_fingerprint_sha256": worker.certificate_sha256,
        "certificate_not_after": worker.certificate_not_after,
    }


@app.post("/v1/jobs/claim")
def claim(request: Request):
    peer, worker = _current_worker(request)
    pack = _pack(worker)
    connection = _connect()
    try:
        result = _run_operation(lambda: claim_for_authenticated_worker(
            connection, peer, _load_ca(), capability_pack=pack,
            required_pool=EXPECTED_POOL,
        ))
        if result.job is None:
            return {"job": None}
        job = result.job
        artifact = connection.execute(
            """SELECT archive_sha256,signed_envelope_json
               FROM installation_job_artifacts WHERE job_id=?""",
            (job.job_id,),
        ).fetchone()
        if artifact is None:
            raise HTTPException(status_code=503, detail="Claimed job has no immutable source artifact")
        try:
            signed_envelope = _issue_attempt_envelope(artifact["signed_envelope_json"])
        except (TypeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=503, detail="Stored signed worker envelope is invalid") from exc
        return {"job": {
            "job_id": job.job_id,
            "repository_id": job.repository_id,
            "source_revision": job.source_revision,
            "vault_snapshot": job.vault_snapshot,
            "archive_sha256": artifact["archive_sha256"],
            "signed_envelope": signed_envelope,
            "worker_id": job.worker_id,
            "lease_token": job.lease_token,
            "lease_generation": job.lease_generation,
            "lease_expires_at": job.lease_expires_at,
            "attempt": job.attempt,
        }}
    finally:
        connection.close()



@app.post("/v1/jobs/{job_id}/archive")
def job_archive(job_id: str, payload: LeaseMutation, request: Request):
    """Return the exact compressed bytes covered by the control-plane signature."""
    peer, worker = _current_worker(request)
    connection = _connect()
    try:
        _run_operation(lambda: heartbeat_for_authenticated_worker(
            connection, peer, _load_ca(), capability_pack=_pack(worker),
            required_pool=EXPECTED_POOL, job_id=job_id,
            lease_token=payload.lease_token, lease_generation=payload.lease_generation,
        ))
        artifact = connection.execute(
            "SELECT archive_sha256,archive_bytes FROM installation_job_artifacts WHERE job_id=?",
            (job_id,),
        ).fetchone()
        if artifact is None:
            raise HTTPException(status_code=404, detail="Job source archive not found")
        return Response(
            content=bytes(artifact["archive_bytes"]),
            media_type="application/gzip",
            headers={
                "X-OMEGA-Archive-SHA256": artifact["archive_sha256"],
                "Cache-Control": "no-store",
            },
        )
    finally:
        connection.close()

@app.post("/v1/jobs/{job_id}/heartbeat")
def job_heartbeat(job_id: str, payload: LeaseMutation, request: Request):
    peer, worker = _current_worker(request)
    connection = _connect()
    try:
        expiry = _run_operation(lambda: heartbeat_for_authenticated_worker(
            connection, peer, _load_ca(), capability_pack=_pack(worker),
            required_pool=EXPECTED_POOL, job_id=job_id,
            lease_token=payload.lease_token, lease_generation=payload.lease_generation,
        ))
        return {"job_id": job_id, "lease_expires_at": expiry}
    finally:
        connection.close()


@app.post("/v1/jobs/{job_id}/transition")
def job_transition(job_id: str, payload: TransitionMutation, request: Request):
    peer, worker = _current_worker(request)
    connection = _connect()
    try:
        _run_operation(lambda: transition_for_authenticated_worker(
            connection, peer, _load_ca(), capability_pack=_pack(worker),
            required_pool=EXPECTED_POOL, job_id=job_id,
            lease_token=payload.lease_token, lease_generation=payload.lease_generation,
            target_state=payload.target_state,
        ))
        return {"job_id": job_id, "state": payload.target_state}
    finally:
        connection.close()


@app.post("/v1/jobs/{job_id}/cancel-ack")
def job_cancel_ack(job_id: str, payload: LeaseMutation, request: Request):
    peer, worker = _current_worker(request)
    connection = _connect()
    try:
        _run_operation(lambda: acknowledge_cancellation_for_authenticated_worker(
            connection, peer, _load_ca(), capability_pack=_pack(worker),
            required_pool=EXPECTED_POOL, job_id=job_id,
            lease_token=payload.lease_token, lease_generation=payload.lease_generation,
        ))
        return {"job_id": job_id, "state": "cancelled"}
    finally:
        connection.close()
