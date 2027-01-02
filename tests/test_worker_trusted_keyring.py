from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from worker.job_authentication import (
    WorkerJobAuthenticationError,
    worker_job_signing_bytes,
    verify_signed_worker_job,
)
from worker.trusted_keyring import (
    TrustedWorkerKey,
    TrustedWorkerKeyError,
    TrustedWorkerKeyring,
)


NOW = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)


def make_keys(revoked=False, not_before=None, not_after=None):
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key = TrustedWorkerKey(
        key_id="control-plane-2027-a",
        public_key_pem=public,
        not_before=not_before or NOW - timedelta(days=1),
        not_after=not_after or NOW + timedelta(days=30),
        revoked=revoked,
    )
    return private, key, TrustedWorkerKeyring((key,))


def make_job():
    return {
        "contract_version": "1.0",
        "job_id": "8c9e6f3a-4a12-4d80-9f0e-6d7e5f4a3210",
        "issued_at": "2027-01-02T11:59:00Z",
        "expires_at": "2027-01-02T12:10:00Z",
        "source": {"repository_id": "123", "upstream_url": "https://github.com/example/project",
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


def envelope_for(job, private, key_id):
    return {
        "key_id": key_id,
        "job": job,
        "signature": base64.b64encode(
            private.sign(worker_job_signing_bytes(job, key_id))
        ).decode("ascii"),
    }


def test_valid_keyring_entry_authenticates_signed_job():
    private, key, keyring = make_keys()
    envelope = envelope_for(make_job(), private, key.key_id)
    result = verify_signed_worker_job(envelope, keyring, now=NOW)
    assert result.key_id == key.key_id


@pytest.mark.parametrize(
    "key",
    [
        TrustedWorkerKey(
            "control-plane-2027-a", b"pem",
            NOW - timedelta(days=2), NOW - timedelta(days=1)
        ),
        TrustedWorkerKey(
            "control-plane-2027-a", b"pem",
            NOW + timedelta(days=1), NOW + timedelta(days=2)
        ),
        TrustedWorkerKey(
            "control-plane-2027-a", b"pem",
            NOW - timedelta(days=1), NOW + timedelta(days=1),
            revoked=True,
        ),
    ],
)
def test_revoked_or_inactive_keys_are_rejected(key):
    ring = TrustedWorkerKeyring((key,))
    with pytest.raises(TrustedWorkerKeyError):
        ring.resolve_public_key(key.key_id, now=NOW)


def test_unknown_key_and_duplicate_ids_are_rejected():
    _, key, ring = make_keys()
    with pytest.raises(TrustedWorkerKeyError, match="not trusted"):
        ring.resolve_public_key("unknown", now=NOW)
    with pytest.raises(TrustedWorkerKeyError, match="duplicate"):
        TrustedWorkerKeyring((key, key))


def test_key_id_is_cryptographically_bound_to_signature():
    private, key, _ = make_keys()
    job = make_job()
    envelope = envelope_for(job, private, key.key_id)
    envelope["key_id"] = "control-plane-2027-alias"
    alias = TrustedWorkerKey(
        "control-plane-2027-alias",
        key.public_key_pem,
        key.not_before,
        key.not_after,
    )
    with pytest.raises(WorkerJobAuthenticationError, match="signature"):
        verify_signed_worker_job(envelope, TrustedWorkerKeyring((alias,)), now=NOW)


def test_keyring_rejects_naive_clock_and_invalid_key_metadata():
    _, key, ring = make_keys()
    with pytest.raises(TrustedWorkerKeyError, match="timezone-aware"):
        ring.resolve_public_key(key.key_id, now=datetime(2027, 1, 2, 12, 0))
    with pytest.raises(TrustedWorkerKeyError, match="timezone-aware"):
        TrustedWorkerKey(
            "key", b"pem", datetime(2027, 1, 1), datetime(2027, 1, 3, tzinfo=timezone.utc)
        )
