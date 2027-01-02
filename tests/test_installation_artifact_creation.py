import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import main
from worker.job_authentication import verify_signed_worker_job


def test_prepares_verified_archive_and_signed_installation_artifact(monkeypatch):
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    monkeypatch.setattr(main, "_worker_signing_material", lambda: ("test-key", private))
    monkeypatch.setattr(main, "verify_independent_vault_snapshot", lambda source, revision: {
        "destination_repository": "ukaeke-stack/omega-vault-agent-reach",
        "vault_commit": "5af4126c3dd563fcb2e6bc13ec763218510569e7",
        "source_commit": revision,
        "upstream_sync": False,
    })
    archive_bytes = b"verified compressed source"
    import hashlib
    digest = hashlib.sha256(archive_bytes).hexdigest()
    monkeypatch.setattr(main, "download_vault_archive", lambda repository, commit: SimpleNamespace(
        archive_bytes=archive_bytes, sha256=digest,
    ))
    monkeypatch.setattr(main, "verify_source_archive", lambda archive, sha: object())
    monkeypatch.setattr(main, "extract_verified_source_archive", lambda *args, **kwargs: Path("/tmp/source"))
    monkeypatch.setattr(main, "verify_agent_reach_snapshot_manifest", lambda *args, **kwargs: object())

    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute("""CREATE TABLE repositories (
        id TEXT, source_url TEXT
    )""")
    connection.execute("INSERT INTO repositories VALUES (?,?)", (
        "repo-123", "https://github.com/Panniantong/Agent-Reach.git",
    ))
    repository = connection.execute("SELECT * FROM repositories").fetchone()
    snapshot, returned_archive, envelope_json = main._prepare_agent_reach_job_artifacts(
        repository, "6b0b283ef90c6078ba1e49d84bfd8b1b24b05722",
        "review-1", "123e4567-e89b-12d3-a456-426614174000",
        datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc),
    )
    envelope = json.loads(envelope_json)
    authenticated = verify_signed_worker_job(envelope, {"test-key": public})
    assert returned_archive == archive_bytes
    assert snapshot["source_archive_sha256"] == digest
    assert authenticated.job["source"]["repository_id"] == "repo-123"
    assert authenticated.job["vault_snapshot"]["archive_sha256"] == digest
    assert authenticated.job["policy"]["no_docker_socket"] is True
    assert authenticated.job["network_policy"]["default"] == "deny"
    connection.close()
