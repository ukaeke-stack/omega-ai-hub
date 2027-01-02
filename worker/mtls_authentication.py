"""Authenticate an mTLS peer against the OMEGA worker registry.

The caller must pass the certificate bytes obtained from the authenticated TLS
transport itself. Never pass a request header, JSON field, or forwarded
fingerprint as peer-certificate evidence.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime

from worker.certificate_authority import (
    VerifiedWorkerPeer,
    WorkerCertificateError,
    verify_worker_peer_certificate,
)
from worker.identity_registry import (
    RegisteredWorker,
    WorkerIdentityError,
    resolve_worker_certificate,
)


class WorkerPeerAuthenticationError(PermissionError):
    """The transport peer is not an active, registered OMEGA worker."""


def authenticate_worker_peer(
    connection: sqlite3.Connection,
    peer_certificate_der_or_pem: bytes,
    trusted_ca_pem: bytes,
    *,
    required_pool: str | None = None,
    required_capability_pack: str | None = None,
    now: datetime | None = None,
) -> RegisteredWorker:
    """Cryptographically verify peer cert, then enforce registry/pool/pack state."""
    try:
        peer: VerifiedWorkerPeer = verify_worker_peer_certificate(
            peer_certificate_der_or_pem, trusted_ca_pem, now=now
        )
        worker = resolve_worker_certificate(
            connection, peer.fingerprint_sha256, now=now
        )
    except (WorkerCertificateError, WorkerIdentityError, sqlite3.Error) as exc:
        raise WorkerPeerAuthenticationError("Worker peer authentication failed") from exc
    if worker.worker_id != peer.worker_id or worker.pool != peer.pool:
        raise WorkerPeerAuthenticationError("Peer certificate identity or pool does not match its registry record")
    if required_pool is not None and worker.pool != required_pool:
        raise WorkerPeerAuthenticationError("Worker is not authorized for this pool")
    if (
        required_capability_pack is not None
        and required_capability_pack not in worker.allowed_capability_packs
    ):
        raise WorkerPeerAuthenticationError("Worker is not authorized for this capability pack")
    return worker
