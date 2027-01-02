import json

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import main


def test_vault_sources_endpoint_reports_snapshot_status_without_secrets(tmp_path, monkeypatch):
    catalog = {
        "owner": "ukaeke-stack",
        "sources": [
            {
                "id": "copied",
                "name": "Copied tool",
                "upstream_repository": "vendor/copied",
                "source_commit": "a" * 40,
                "license_spdx": "MIT",
                "destination_repository": "ukaeke-stack/omega-vault-copied",
                "copy_status": "verified_snapshot",
                "upstream_sync": False,
                "vault_commit": "c" * 40,
                "copied_at": "2027-01-01T00:00:00Z",
                "token": "must-never-be-exposed",
            },
            {
                "id": "pending",
                "name": "Pending tool",
                "copy_status": "approved_for_snapshot_pending_worker",
            },
        ],
    }
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(catalog), encoding="utf-8")
    monkeypatch.setattr(main, "VAULT_CATALOG_PATH", path)
    response = TestClient(main.app).get("/v1/vault/sources")

    assert response.status_code == 200
    body = response.json()
    assert body["summary"] == {
        "total": 2,
        "verified_snapshots": 1,
        "pending_or_deferred": 1,
    }
    assert body["sources"][0]["snapshot_verified"] is True
    assert "token" not in json.dumps(body)
    assert "must-never-be-exposed" not in response.text


def test_vault_gate_rejects_snapshot_outside_configured_owner(tmp_path, monkeypatch):
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps({
        "owner": "ukaeke-stack",
        "sources": [{
            "upstream_url": "https://github.com/vendor/tool.git",
            "source_commit": "c" * 40,
            "copy_status": "verified_snapshot",
            "destination_repository": "someone-else/omega-vault-tool",
            "upstream_sync": False,
            "vault_commit": "d" * 40,
        }],
    }), encoding="utf-8")
    monkeypatch.setattr(main, "VAULT_CATALOG_PATH", path)

    with pytest.raises(HTTPException) as error:
        main.verify_independent_vault_snapshot("https://github.com/vendor/tool", "c" * 40)
    assert error.value.status_code == 409


def test_vault_gate_accepts_exact_omega_owned_snapshot(tmp_path, monkeypatch):
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps({
        "owner": "ukaeke-stack",
        "sources": [{
            "upstream_url": "https://github.com/Panniantong/Agent-Reach.git",
            "source_commit": "6b0b283ef90c6078ba1e49d84bfd8b1b24b05722",
            "copy_status": "verified_snapshot",
            "destination_repository": "ukaeke-stack/omega-vault-agent-reach",
            "vault_commit": "5af4126c3dd563fcb2e6bc13ec763218510569e7",
            "upstream_sync": False,
        }],
    }), encoding="utf-8")
    monkeypatch.setattr(main, "VAULT_CATALOG_PATH", path)

    result = main.verify_independent_vault_snapshot("https://github.com/Panniantong/Agent-Reach.git", "6b0b283ef90c6078ba1e49d84bfd8b1b24b05722")
    assert result["destination_repository"] == "ukaeke-stack/omega-vault-agent-reach"
    assert result["vault_commit"] == "5af4126c3dd563fcb2e6bc13ec763218510569e7"
    assert result["upstream_sync"] is False


def test_vault_sources_does_not_trust_status_label_alone(tmp_path, monkeypatch):
    catalog = {
        "owner": "ukaeke-stack",
        "sources": [{
            "id": "spoofed",
            "copy_status": "verified_snapshot",
            "upstream_sync": True,
            "destination_repository": "attacker/omega-vault-tool",
            "source_commit": "a" * 40,
            "source_archive_sha256": "b" * 64,
        }],
    }
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(catalog), encoding="utf-8")
    monkeypatch.setattr(main, "VAULT_CATALOG_PATH", path)

    response = TestClient(main.app).get("/v1/vault/sources")
    assert response.status_code == 200
    body = response.json()
    assert body["summary"]["verified_snapshots"] == 0
    assert body["sources"][0]["snapshot_verified"] is False


def test_vault_sources_rejects_invalid_owner(tmp_path, monkeypatch):
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps({"owner": "../attacker", "sources": []}), encoding="utf-8")
    monkeypatch.setattr(main, "VAULT_CATALOG_PATH", path)

    response = TestClient(main.app).get("/v1/vault/sources")
    assert response.status_code == 503
