"""Authenticated worker control-plane operations.

Every operation first validates the live peer certificate against the OMEGA CA
and registry. Lease credentials and generation fencing remain independently
required for all mutations after claim.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime

from app.worker_leases import (
    ClaimedJob, acknowledge_cancellation, claim_next_job, heartbeat,
    transition_job,
)
from worker.identity_registry import RegisteredWorker
from worker.mtls_authentication import authenticate_worker_peer


PACK_VAULTS = {
    "public-web-github-read": "ukaeke-stack/omega-vault-agent-reach",
}


class WorkerControlError(PermissionError):
    """The authenticated worker is not permitted to perform this operation."""


@dataclass(frozen=True)
class AuthenticatedClaim:
    worker: RegisteredWorker
    job: ClaimedJob | None


def _authenticate(connection, peer_certificate, ca_pem, pack, pool, now):
    worker = authenticate_worker_peer(
        connection, peer_certificate, ca_pem,
        required_pool=pool, required_capability_pack=pack, now=now,
    )
    if pack not in PACK_VAULTS:
        raise WorkerControlError("Capability pack has no enabled vault mapping")
    return worker


def claim_for_authenticated_worker(
    connection: sqlite3.Connection,
    peer_certificate: bytes,
    trusted_ca_pem: bytes,
    *,
    capability_pack: str,
    required_pool: str,
    now: datetime | None = None,
) -> AuthenticatedClaim:
    worker = _authenticate(
        connection, peer_certificate, trusted_ca_pem, capability_pack, required_pool, now
    )
    job = claim_next_job(
        connection, worker.worker_id,
        lease_seconds=900,
        vault_repository=PACK_VAULTS[capability_pack],
        require_artifact=True,
    )
    return AuthenticatedClaim(worker=worker, job=job)


def heartbeat_for_authenticated_worker(
    connection: sqlite3.Connection,
    peer_certificate: bytes,
    trusted_ca_pem: bytes,
    *,
    capability_pack: str,
    required_pool: str,
    job_id: str,
    lease_token: str,
    lease_generation: int,
    now: datetime | None = None,
    lease_seconds: int = 900,
) -> str:
    worker = _authenticate(
        connection, peer_certificate, trusted_ca_pem, capability_pack, required_pool, now
    )
    return heartbeat(
        connection, job_id, worker.worker_id, lease_token, lease_generation,
        lease_seconds=lease_seconds,
    )


def transition_for_authenticated_worker(
    connection: sqlite3.Connection,
    peer_certificate: bytes,
    trusted_ca_pem: bytes,
    *,
    capability_pack: str,
    required_pool: str,
    job_id: str,
    lease_token: str,
    lease_generation: int,
    target_state: str,
    now: datetime | None = None,
) -> None:
    worker = _authenticate(
        connection, peer_certificate, trusted_ca_pem, capability_pack, required_pool, now
    )
    transition_job(
        connection, job_id, worker.worker_id, lease_token,
        lease_generation, target_state,
    )


def acknowledge_cancellation_for_authenticated_worker(
    connection: sqlite3.Connection,
    peer_certificate: bytes,
    trusted_ca_pem: bytes,
    *,
    capability_pack: str,
    required_pool: str,
    job_id: str,
    lease_token: str,
    lease_generation: int,
    now: datetime | None = None,
) -> None:
    worker = _authenticate(
        connection, peer_certificate, trusted_ca_pem, capability_pack, required_pool, now
    )
    acknowledge_cancellation(
        connection, job_id, worker.worker_id, lease_token, lease_generation
    )
