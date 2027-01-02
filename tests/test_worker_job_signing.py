import copy
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from worker.job_authentication import verify_signed_worker_job
from worker.job_signing import (
    WorkerJobSigningError, sign_worker_job, signed_worker_job_envelope_dict,
)


def valid_job():
    return {
        "contract_version": "1.0",
        "job_id": "123e4567-e89b-12d3-a456-426614174000",
        "issued_at": "2027-01-02T12:00:00Z",
        "expires_at": "2027-01-02T12:05:00Z",
        "source": {
            "repository_id": "repo-1",
            "upstream_url": "https://github.com/Panniantong/Agent-Reach",
            "commit_sha": "a"*40,
            "review_decision_id": "review-1",
        },
        "vault_snapshot": {
            "repository": "ukaeke-stack/omega-vault-agent-reach",
            "commit_sha": "b"*40,
            "archive_sha256": "c"*64,
            "upstream_sync": False,
        },
        "build": {"adapter": "static", "plan_digest": "d"*64, "source_read_only": True},
        "limits": {
            "cpu_millicores": 1000, "memory_mib": 512, "disk_mib": 512,
            "pids": 128, "wall_seconds": 300, "max_output_mib": 10,
        },
        "network_policy": {
            "default": "deny", "allowlist": ["api.github.com:443"],
            "allowed_schemes": ["https"], "max_redirects": 3,
            "dns_policy": "resolve_validate_pin_per_redirect",
            "reject_non_global_addresses": True, "proxy_mode": "disabled",
            "egress_firewall_required": True, "max_response_bytes": 5242880,
        },
        "policy": {
            "credential_free_test": True, "no_host_mounts": True,
            "no_docker_socket": True, "non_root": True, "no_cloud_metadata": True,
        },
    }


def keypair():
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def test_signer_produces_envelope_accepted_by_worker_verifier():
    private, public = keypair()
    envelope = signed_worker_job_envelope_dict(
        sign_worker_job(valid_job(), private, key_id="omega-ci-2027")
    )
    authenticated = verify_signed_worker_job(envelope, {"omega-ci-2027": public})
    assert authenticated.job["job_id"] == valid_job()["job_id"]
    assert authenticated.key_id == "omega-ci-2027"


def test_signature_binds_complete_job_and_key_id():
    private, public = keypair()
    envelope = signed_worker_job_envelope_dict(sign_worker_job(valid_job(), private, key_id="key-a"))
    changed = copy.deepcopy(envelope)
    changed["job"]["source"]["commit_sha"] = "e"*40
    with pytest.raises(Exception, match="signature verification failed"):
        verify_signed_worker_job(changed, {"key-a": public})
    with pytest.raises(Exception, match="signing key is not trusted"):
        verify_signed_worker_job(envelope, {"key-b": public})


def test_signer_rejects_invalid_job_and_non_ed25519_key():
    private, _ = keypair()
    bad = valid_job()
    bad["network_policy"]["default"] = "allow"
    with pytest.raises(WorkerJobSigningError, match="schema violation"):
        sign_worker_job(bad, private, key_id="key")
    rsa = __import__("cryptography.hazmat.primitives.asymmetric.rsa", fromlist=["generate_private_key"])
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    with pytest.raises(WorkerJobSigningError, match="Only Ed25519"):
        sign_worker_job(valid_job(), pem, key_id="key")
