import json
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException

from worker.api import _issue_attempt_envelope
from worker.job_authentication import verify_signed_worker_job
from worker.job_signing import sign_worker_job, signed_worker_job_envelope_dict


def job():
    return {
        "contract_version": "1.0",
        "job_id": "123e4567-e89b-12d3-a456-426614174000",
        "issued_at": "2027-01-02T12:00:00Z",
        "expires_at": "2027-01-02T13:00:00Z",
        "source": {"repository_id": "r", "upstream_url": "https://github.com/Panniantong/Agent-Reach",
                   "commit_sha": "a"*40, "review_decision_id": "d"},
        "vault_snapshot": {"repository": "ukaeke-stack/omega-vault-agent-reach",
                           "commit_sha": "b"*40, "archive_sha256": "c"*64, "upstream_sync": False},
        "build": {"adapter": "python", "plan_digest": "d"*64, "source_read_only": True,
                  "entrypoint": ["python", "-I", "-S", "-c", "pass"]},
        "limits": {"cpu_millicores": 1000, "memory_mib": 512, "disk_mib": 512,
                   "pids": 128, "wall_seconds": 300, "max_output_mib": 10},
        "network_policy": {"default": "deny", "allowlist": ["api.github.com:443"],
                           "allowed_schemes": ["https"], "max_redirects": 3,
                           "dns_policy": "resolve_validate_pin_per_redirect",
                           "reject_non_global_addresses": True, "proxy_mode": "disabled",
                           "egress_firewall_required": True, "max_response_bytes": 5242880},
        "policy": {"credential_free_test": True, "no_host_mounts": True,
                   "no_docker_socket": True, "non_root": True, "no_cloud_metadata": True},
    }


def test_each_claim_attempt_receives_a_fresh_signed_job_id(monkeypatch, tmp_path):
    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public_pem = key.public_key().public_bytes(serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    key_path = tmp_path / "signing.pem"
    key_path.write_bytes(private_pem)
    key_path.chmod(0o600)
    monkeypatch.setenv("OMEGA_WORKER_SIGNING_PRIVATE_KEY_FILE", str(key_path))
    monkeypatch.setenv("OMEGA_WORKER_SIGNING_KEY_ID", "omega-key")
    base = signed_worker_job_envelope_dict(sign_worker_job(job(), private_pem, key_id="omega-key"))
    first = _issue_attempt_envelope(json.dumps(base))
    second = _issue_attempt_envelope(json.dumps(base))
    assert first["job"]["job_id"] != second["job"]["job_id"]
    assert first["job"]["source"] == second["job"]["source"]
    verify_signed_worker_job(first, {"omega-key": public_pem})
    verify_signed_worker_job(second, {"omega-key": public_pem})


def test_attempt_reissue_rejects_tampered_stored_envelope(monkeypatch, tmp_path):
    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    key_path = tmp_path / "signing.pem"
    key_path.write_bytes(private_pem)
    key_path.chmod(0o600)
    monkeypatch.setenv("OMEGA_WORKER_SIGNING_PRIVATE_KEY_FILE", str(key_path))
    monkeypatch.setenv("OMEGA_WORKER_SIGNING_KEY_ID", "omega-key")
    base = signed_worker_job_envelope_dict(sign_worker_job(job(), private_pem, key_id="omega-key"))
    base["job"]["source"]["commit_sha"] = "e"*40
    with pytest.raises(HTTPException) as exc:
        _issue_attempt_envelope(json.dumps(base))
    assert exc.value.status_code == 503
