"""One-time GitHub Actions worker bootstrap issuer orchestration.

This function is called only inside a trusted issuer process. It verifies and
consumes the OIDC identity, issues a short-lived client certificate, then
registers its fingerprint. The CA private key must be provisioned out of band.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping

from worker.certificate_authority import IssuedWorkerCertificate, issue_worker_certificate
from worker.github_oidc_exchange import verify_and_consume_github_oidc_token
from worker.github_oidc_policy import GitHubOIDCTrustPolicy
from worker.identity_registry import (
    initialize_worker_identity_schema,
    register_worker,
    register_worker_certificate,
)


INITIAL_CAPABILITY_PACKS = ("public-web-github-read",)


@dataclass(frozen=True)
class WorkerBootstrapResponse:
    worker_id: str
    pool: str
    certificate_pem: bytes
    ca_certificate_pem: bytes
    certificate_fingerprint_sha256: str
    certificate_not_before: datetime
    certificate_not_after: datetime


def bootstrap_github_actions_worker(
    *,
    token: str,
    jwks: Mapping[str, Any],
    policy: GitHubOIDCTrustPolicy,
    csr_pem: bytes,
    ca_certificate_pem: bytes,
    ca_private_key_pem: bytes,
    database: sqlite3.Connection,
    pool: str,
    now: datetime | None = None,
) -> WorkerBootstrapResponse:
    """Verify OIDC, consume replay, issue cert and register the ephemeral worker.

    A failure after replay consumption intentionally burns that workflow run
    attempt. A new GitHub Actions run is required; this avoids retry races.
    """
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("Bootstrap clock must be timezone-aware")
    if not isinstance(database, sqlite3.Connection):
        raise ValueError("A SQLite database connection is required")
    epoch = int(current.timestamp())

    grant = verify_and_consume_github_oidc_token(
        token, jwks, policy, database, now=epoch
    )
    issued: IssuedWorkerCertificate = issue_worker_certificate(
        csr_pem, ca_certificate_pem, ca_private_key_pem,
        grant.identity, pool=pool, now=current,
    )

    try:
        database.execute("BEGIN IMMEDIATE")
        initialize_worker_identity_schema(database)
        register_worker(
            database, issued.worker_id, pool, list(INITIAL_CAPABILITY_PACKS),
            registered_by=f"github-oidc:{grant.identity.repository_id}:{grant.identity.run_id}",
            now=current,
        )
        register_worker_certificate(
            database, issued.worker_id, issued.fingerprint_sha256,
            issued.not_before, issued.not_after, now=current,
        )
        database.commit()
    except Exception:
        database.rollback()
        raise

    return WorkerBootstrapResponse(
        worker_id=issued.worker_id,
        pool=issued.pool,
        certificate_pem=issued.certificate_pem,
        ca_certificate_pem=issued.ca_certificate_pem,
        certificate_fingerprint_sha256=issued.fingerprint_sha256,
        certificate_not_before=issued.not_before,
        certificate_not_after=issued.not_after,
    )
