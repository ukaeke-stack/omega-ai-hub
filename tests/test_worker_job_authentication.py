from __future__ import annotations

import base64
import json
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from worker.job_authentication import (
    WorkerJobAuthenticationError,
    canonical_worker_job_bytes,
    worker_job_signing_bytes,
    verify_signed_worker_job,
    verify_signed_worker_job_json,
)


def valid_job():
    return {
        "contract_version": "1.0",
        "job_id": "8c9e6f3a-4a12-4d80-9f0e-6d7e5f4a3210",
        "issued_at": "2027-01-02T11:59:00Z",
        "expires_at": "2027-01-02T12:10:00Z",
        "source": {
            "repository_id": "123456",
            "upstream_url": "https://github.com/example/project",
            "commit_sha": "a" * 40,
            "review_decision_id": "review-123",
        },
        "vault_snapshot": {
            "repository": "ukaeke-stack/omega-vault-agent-reach",
            "commit_sha": "b" * 40,
            "archive_sha256": "c" * 64,
            "upstream_sync": False,
        },
        "build": {
            "adapter": "static",
            "plan_digest": "d" * 64,
            "source_read_only": True,
        },
        "limits": {
            "cpu_millicores": 500,
            "memory_mib": 512,
            "disk_mib": 1024,
            "pids": 64,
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
            "max_response_bytes": 5242880,
        },
        "policy": {
            "credential_free_test": True,
            "no_host_mounts": True,
            "no_docker_socket": True,
            "non_root": True,
            "no_cloud_metadata": True,
        },
    }


@pytest.fixture
def keys():
    private = Ed25519PrivateKey.generate()
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private, {"control-plane-test-1": public_pem}


def signed_envelope(job, private, key_id="control-plane-test-1"):
    signature = private.sign(worker_job_signing_bytes(job, key_id))
    return {
        "key_id": key_id,
        "job": job,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def test_valid_ed25519_signed_job_is_authenticated_and_schema_checked(keys):
    private, trusted = keys
    result = verify_signed_worker_job(signed_envelope(valid_job(), private), trusted)
    assert result.key_id == "control-plane-test-1"
    assert result.job["job_id"] == valid_job()["job_id"]
    assert result.canonical_payload == canonical_worker_job_bytes(valid_job())


def test_signature_binds_every_job_field(keys):
    private, trusted = keys
    job = valid_job()
    envelope = signed_envelope(job, private)
    envelope["job"]["build"]["adapter"] = "python"
    with pytest.raises(WorkerJobAuthenticationError, match="signature"):
        verify_signed_worker_job(envelope, trusted)


def test_unknown_key_and_invalid_signature_are_rejected(keys):
    private, trusted = keys
    envelope = signed_envelope(valid_job(), private)
    envelope["key_id"] = "unknown"
    with pytest.raises(WorkerJobAuthenticationError, match="not trusted"):
        verify_signed_worker_job(envelope, trusted)

    envelope = signed_envelope(valid_job(), private)
    envelope["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
    with pytest.raises(WorkerJobAuthenticationError, match="signature"):
        verify_signed_worker_job(envelope, trusted)


def test_schema_rejects_missing_fields_extra_fields_and_bad_limits(keys):
    private, trusted = keys
    job = valid_job()
    del job["limits"]["pids"]
    with pytest.raises(WorkerJobAuthenticationError, match="schema violation"):
        verify_signed_worker_job(signed_envelope(job, private), trusted)

    job = valid_job()
    job["unexpected"] = "not permitted"
    with pytest.raises(WorkerJobAuthenticationError, match="schema violation"):
        verify_signed_worker_job(signed_envelope(job, private), trusted)

    job = valid_job()
    job["limits"]["pids"] = True
    with pytest.raises(WorkerJobAuthenticationError, match="schema violation"):
        verify_signed_worker_job(signed_envelope(job, private), trusted)


def test_json_envelope_rejects_duplicate_keys_and_invalid_json(keys):
    private, trusted = keys
    envelope = signed_envelope(valid_job(), private)
    raw = json.dumps(envelope, separators=(",", ":"))
    verify_signed_worker_job_json(raw, trusted)
    with pytest.raises(WorkerJobAuthenticationError, match="duplicate"):
        verify_signed_worker_job_json('{"key_id":"a","key_id":"b","job":{},"signature":"x"}', trusted)
    with pytest.raises(WorkerJobAuthenticationError, match="valid JSON"):
        verify_signed_worker_job_json("{", trusted)


def test_non_json_values_and_wrong_key_types_are_rejected(keys):
    private, trusted = keys
    job = valid_job()
    job["build"]["entrypoint"] = [object()]
    envelope = signed_envelope(valid_job(), private)
    envelope["job"] = job
    with pytest.raises(WorkerJobAuthenticationError, match="non-JSON"):
        verify_signed_worker_job(envelope, trusted)

    envelope = signed_envelope(valid_job(), private)
    envelope["key_id"] = "missing"
    with pytest.raises(WorkerJobAuthenticationError):
        verify_signed_worker_job(envelope, trusted)


def test_rejects_envelope_with_extra_fields(keys):
    private, trusted = keys
    envelope = signed_envelope(valid_job(), private)
    envelope["algorithm"] = "none"
    with pytest.raises(WorkerJobAuthenticationError, match="exactly"):
        verify_signed_worker_job(envelope, trusted)
