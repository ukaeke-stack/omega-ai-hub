from __future__ import annotations

import base64
import hashlib
import io
import json
import sqlite3
import tarfile
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from worker.job_authentication import worker_job_signing_bytes
from worker.job_replay import initialize_worker_job_replay_store
from worker.job_pipeline import prepare_worker_job


NOW = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)
SOURCE_REPOSITORY = "https://github.com/example/project"
SOURCE_COMMIT = "a" * 40


def make_archive(*, corrupt_source_hash=False):
    files = {
        "agent_reach/__init__.py": b"# frozen source\n",
        "LICENSE": b"MIT License\n",
    }
    manifest_files = [
        {
            "path": name,
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        for name, data in files.items()
    ]
    if corrupt_source_hash:
        manifest_files[0]["sha256"] = "0" * 64
    manifest = {
        "schema_version": "1.0",
        "tool_id": "agent-reach",
        "source_repository": SOURCE_REPOSITORY + ".git",
        "source_commit": SOURCE_COMMIT,
        "source_tree_sha": "e" * 40,
        "license": {
            "declared_spdx": "MIT",
            "file": "LICENSE",
            "sha256": hashlib.sha256(files["LICENSE"]).hexdigest(),
        },
        "imported_at_utc": "2027-01-01T00:00:00+00:00",
        "destination_visibility": "public",
        "automatic_upstream_sync": False,
        "source_file_count": len(manifest_files),
        "source_total_bytes": sum(item["size_bytes"] for item in manifest_files),
        "files": manifest_files,
    }
    entries = dict(files)
    entries["SNAPSHOT-MANIFEST.json"] = json.dumps(
        manifest, sort_keys=True, separators=(",", ":")
    ).encode()
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        root = tarfile.TarInfo("vault-snapshot/")
        root.type = tarfile.DIRTYPE
        archive.addfile(root)
        for name, data in entries.items():
            info = tarfile.TarInfo("vault-snapshot/" + name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return output.getvalue()


def make_job(archive):
    return {
        "contract_version": "1.0",
        "job_id": "8c9e6f3a-4a12-4d80-9f0e-6d7e5f4a3210",
        "issued_at": "2027-01-02T11:59:00Z",
        "expires_at": "2027-01-02T12:10:00Z",
        "source": {
            "repository_id": "123",
            "upstream_url": SOURCE_REPOSITORY,
            "commit_sha": SOURCE_COMMIT,
            "review_decision_id": "review-1",
        },
        "vault_snapshot": {
            "repository": "ukaeke-stack/omega-vault-agent-reach",
            "commit_sha": "b" * 40,
            "archive_sha256": hashlib.sha256(archive).hexdigest(),
            "upstream_sync": False,
        },
        "build": {"adapter": "static", "plan_digest": "d" * 64, "source_read_only": True},
        "limits": {
            "cpu_millicores": 500, "memory_mib": 512, "disk_mib": 1024,
            "pids": 64, "wall_seconds": 300, "max_output_mib": 10,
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


def signed_envelope(job):
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    envelope = {
        "key_id": "test-key",
        "job": job,
        "signature": base64.b64encode(
            private.sign(worker_job_signing_bytes(job, "test-key"))
        ).decode(),
    }
    return json.dumps(envelope), {"test-key": public}


def setup_store():
    connection = sqlite3.connect(":memory:")
    initialize_worker_job_replay_store(connection)
    return connection


def test_pipeline_authenticates_verifies_consumes_and_checks_snapshot_manifest(tmp_path):
    archive = make_archive()
    envelope, keys = signed_envelope(make_job(archive))
    connection = setup_store()
    result = prepare_worker_job(envelope, keys, archive, connection, tmp_path, now=NOW)
    assert result.source_root == tmp_path / "vault-snapshot"
    assert (result.source_root / "agent_reach/__init__.py").read_bytes() == b"# frozen source\n"
    assert result.verified_snapshot.source_repository == "example/project"
    assert result.verified_snapshot.source_commit == SOURCE_COMMIT
    assert result.verified_snapshot.source_file_count == 2
    assert len(result.payload_sha256) == 64
    assert connection.execute("SELECT COUNT(*) FROM omega_worker_job_replay").fetchone()[0] == 1


def test_bad_archive_digest_is_rejected_before_job_id_is_consumed(tmp_path):
    archive = make_archive()
    job = make_job(archive)
    job["vault_snapshot"]["archive_sha256"] = "0" * 64
    envelope, keys = signed_envelope(job)
    connection = setup_store()
    with pytest.raises(ValueError, match="does not match"):
        prepare_worker_job(envelope, keys, archive, connection, tmp_path, now=NOW)
    assert connection.execute("SELECT COUNT(*) FROM omega_worker_job_replay").fetchone()[0] == 0
    assert list(tmp_path.iterdir()) == []


def test_manifest_source_hash_mismatch_fails_after_consumption(tmp_path):
    archive = make_archive(corrupt_source_hash=True)
    envelope, keys = signed_envelope(make_job(archive))
    connection = setup_store()
    with pytest.raises(ValueError, match="hash mismatch"):
        prepare_worker_job(envelope, keys, archive, connection, tmp_path, now=NOW)
    assert connection.execute("SELECT COUNT(*) FROM omega_worker_job_replay").fetchone()[0] == 1
    assert (tmp_path / "vault-snapshot").exists()


def test_replay_is_rejected_before_second_extraction(tmp_path):
    archive = make_archive()
    envelope, keys = signed_envelope(make_job(archive))
    connection = setup_store()
    prepare_worker_job(envelope, keys, archive, connection, tmp_path, now=NOW)
    with pytest.raises(ValueError, match="already been consumed"):
        prepare_worker_job(envelope, keys, archive, connection, tmp_path, now=NOW)
    assert (tmp_path / "vault-snapshot" / "agent_reach/__init__.py").exists()


def test_invalid_signature_fails_before_archive_or_replay_changes(tmp_path):
    archive = make_archive()
    envelope, keys = signed_envelope(make_job(archive))
    envelope = json.loads(envelope)
    envelope["signature"] = base64.b64encode(b"x" * 64).decode()
    connection = setup_store()
    with pytest.raises(ValueError, match="signature"):
        prepare_worker_job(json.dumps(envelope), keys, archive, connection, tmp_path, now=NOW)
    assert connection.execute("SELECT COUNT(*) FROM omega_worker_job_replay").fetchone()[0] == 0
    assert list(tmp_path.iterdir()) == []
