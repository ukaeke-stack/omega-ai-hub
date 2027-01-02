from __future__ import annotations

import base64
import sqlite3
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from worker.job_authentication import worker_job_signing_bytes, verify_signed_worker_job
from worker.job_contract import validate_worker_job_security_contract
from worker.job_replay import (
    WorkerJobReplayError,
    consume_worker_job_once,
    initialize_worker_job_replay_store,
)


NOW = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)


def valid_job():
    return {
        "contract_version": "1.0",
        "job_id": "8c9e6f3a-4a12-4d80-9f0e-6d7e5f4a3210",
        "issued_at": "2027-01-02T11:59:00Z",
        "expires_at": "2027-01-02T12:10:00Z",
        "source": {"repository_id": "123", "upstream_url": "https://github.com/a/b",
                   "commit_sha": "a" * 40, "review_decision_id": "review-1"},
        "vault_snapshot": {"repository": "ukaeke-stack/omega-vault-agent-reach",
                           "commit_sha": "b" * 40, "archive_sha256": "c" * 64,
                           "upstream_sync": False},
        "build": {"adapter": "static", "plan_digest": "d" * 64, "source_read_only": True},
        "limits": {"cpu_millicores": 500, "memory_mib": 512, "disk_mib": 1024,
                   "pids": 64, "wall_seconds": 300, "max_output_mib": 10},
        "network_policy": {"default": "deny", "allowlist": ["api.github.com:443"],
                           "allowed_schemes": ["https"], "max_redirects": 3,
                           "dns_policy": "resolve_validate_pin_per_redirect",
                           "reject_non_global_addresses": True, "proxy_mode": "disabled",
                           "egress_firewall_required": True, "max_response_bytes": 5242880},
        "policy": {"credential_free_test": True, "no_host_mounts": True,
                   "no_docker_socket": True, "non_root": True, "no_cloud_metadata": True},
    }


def setup():
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    job = valid_job()
    signature = base64.b64encode(private.sign(worker_job_signing_bytes(job, "test-key"))).decode()
    auth = verify_signed_worker_job(
        {"key_id": "test-key", "job": job, "signature": signature},
        {"test-key": public},
    )
    contract = validate_worker_job_security_contract(job, now=NOW)
    connection = sqlite3.connect(":memory:")
    initialize_worker_job_replay_store(connection)
    return connection, auth, contract


def test_first_job_consumption_succeeds_and_persists_digest():
    connection, auth, contract = setup()
    digest = consume_worker_job_once(connection, auth, contract, now=NOW)
    row = connection.execute(
        "SELECT job_id, key_id, payload_sha256 FROM omega_worker_job_replay"
    ).fetchone()
    assert row == (contract.job_id, "test-key", digest)
    assert len(digest) == 64


def test_repeated_job_id_is_rejected_atomically():
    connection, auth, contract = setup()
    consume_worker_job_once(connection, auth, contract, now=NOW)
    with pytest.raises(WorkerJobReplayError, match="already been consumed"):
        consume_worker_job_once(connection, auth, contract, now=NOW)
    assert connection.execute("SELECT COUNT(*) FROM omega_worker_job_replay").fetchone()[0] == 1


def test_identity_mismatch_expired_job_and_naive_clock_are_rejected():
    connection, auth, contract = setup()
    from dataclasses import replace
    with pytest.raises(WorkerJobReplayError, match="identities differ"):
        consume_worker_job_once(connection, auth, replace(contract, job_id="different"), now=NOW)
    with pytest.raises(WorkerJobReplayError, match="expired"):
        consume_worker_job_once(connection, auth, contract, now=datetime(2027, 1, 2, 12, 11, tzinfo=timezone.utc))
    with pytest.raises(WorkerJobReplayError, match="timezone-aware"):
        consume_worker_job_once(connection, auth, contract, now=datetime(2027, 1, 2, 12, 0))
    assert connection.execute("SELECT COUNT(*) FROM omega_worker_job_replay").fetchone()[0] == 0


def test_replay_store_requires_sqlite_connection():
    with pytest.raises(WorkerJobReplayError):
        initialize_worker_job_replay_store(object())
