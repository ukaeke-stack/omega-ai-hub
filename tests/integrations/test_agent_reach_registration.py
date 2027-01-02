from __future__ import annotations

import json

from fastapi.testclient import TestClient

from app import main


def _manifest() -> dict:
    return {
        "schema_version": 1,
        "capability_id": "agent-reach-public-read",
        "name": "Agent Reach Public Read",
        "version": "0.1.0",
        "state": "disabled",
        "requires_admin_approval": True,
        "read_only": True,
        "credential_free": True,
        "source": {
            "upstream_repository": "https://github.com/Panniantong/Agent-Reach",
            "upstream_commit": "6b0b283ef90c6078ba1e49d84bfd8b1b24b05722",
            "vault_repository": "ukaeke-stack/omega-vault-agent-reach",
            "vault_commit": "5af4126c3dd563fcb2e6bc13ec763218510569e7",
            "package_version": "1.6.3",
            "license": "MIT",
            "automatic_upstream_sync": False,
        },
        "runtime": {
            "installed": False,
            "provider_calls_tested": False,
            "worker_api_wired": False,
        },
        "network_policy": {
            "default": "deny",
            "egress_firewall_required": True,
            "allowed_schemes": ["https"],
            "dns_policy": "resolve_validate_pin_per_redirect",
            "reject_non_global_addresses": True,
            "proxy_mode": "disabled",
            "max_redirects": 3,
            "max_response_bytes": 5242880,
            "allowlist": [
                {"host": "api.github.com", "port": 443},
                {"host": "mcp.exa.ai", "port": 443},
            ],
        },
        "operations": [
            {"id": "web.search", "adapter_method": "search_web", "channel": "web", "access": "read"},
            {"id": "github.search", "adapter_method": "search_github", "channel": "github", "access": "read"},
            {"id": "github.read", "adapter_method": "read_github", "channel": "github", "access": "read"},
        ],
        "disabled_operations": [
            "web.read_url", "browser", "cdp", "cookies", "sessions", "social",
            "video", "write", "publish", "install", "update", "shell",
        ],
        "provenance_required": [
            "request_id", "source_repository", "source_commit", "channel",
            "operation", "retrieved_at", "adapter_version", "result_sha256",
        ],
    }


def test_agent_reach_registers_disabled_and_audits(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    manifest_path = tmp_path / "capability-manifest.json"
    manifest_path.write_text(json.dumps(_manifest()), encoding="utf-8")
    monkeypatch.setattr(main, "AGENT_REACH_MANIFEST_PATH", manifest_path)
    main.initialize_database()

    response = TestClient(main.app).post("/v1/capabilities/agent-reach")
    assert response.status_code == 201
    result = response.json()
    assert result["state"] == "disabled"
    assert result["name"] == "Agent Reach Public Read"
    assert result["contract"]["execution_enabled"] is False
    assert len(result["contract"]["manifest_sha256"]) == 64

    events = TestClient(main.app).get("/v1/audit-events").json()
    assert events[0]["event_type"] == "capability.agent_reach_registered_disabled"
    assert events[0]["detail"]["execution_enabled"] is False


def test_agent_reach_registration_rejects_manifest_with_runtime_enabled(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    manifest = _manifest()
    manifest["runtime"]["installed"] = True
    manifest_path = tmp_path / "capability-manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(main, "AGENT_REACH_MANIFEST_PATH", manifest_path)
    main.initialize_database()

    response = TestClient(main.app).post("/v1/capabilities/agent-reach")
    assert response.status_code == 409
    assert TestClient(main.app).get("/v1/capabilities").json() == []


def test_agent_reach_registration_rejects_enabled_or_write_operation(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    manifest = _manifest()
    manifest["operations"][0]["access"] = "write"
    manifest_path = tmp_path / "capability-manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(main, "AGENT_REACH_MANIFEST_PATH", manifest_path)
    main.initialize_database()

    response = TestClient(main.app).post("/v1/capabilities/agent-reach")
    assert response.status_code == 409
    assert TestClient(main.app).get("/v1/capabilities").json() == []


def test_agent_reach_registration_rejects_unapproved_network_host(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    manifest = _manifest()
    manifest["network_policy"].update({
        "allowed_schemes": ["https"],
        "dns_policy": "resolve_validate_pin_per_redirect",
        "reject_non_global_addresses": True,
        "proxy_mode": "disabled",
        "max_redirects": 3,
        "allowlist": [{"host": "attacker.example", "port": 443}, {"host": "mcp.exa.ai", "port": 443}],
    })
    manifest_path = tmp_path / "capability-manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(main, "AGENT_REACH_MANIFEST_PATH", manifest_path)
    main.initialize_database()

    response = TestClient(main.app).post("/v1/capabilities/agent-reach")
    assert response.status_code == 409
    assert TestClient(main.app).get("/v1/capabilities").json() == []


def test_agent_reach_registration_requires_admin_key_when_configured(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    manifest_path = tmp_path / "capability-manifest.json"
    manifest_path.write_text(json.dumps(_manifest()), encoding="utf-8")
    monkeypatch.setattr(main, "AGENT_REACH_MANIFEST_PATH", manifest_path)
    monkeypatch.setenv("OMEGA_HUB_ADMIN_API_KEY", "test-admin-secret")
    main.initialize_database()

    response = TestClient(main.app).post("/v1/capabilities/agent-reach")
    assert response.status_code == 401
    assert TestClient(main.app).get("/v1/capabilities").json() == []


def test_agent_reach_registration_is_not_repeatable(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    manifest_path = tmp_path / "capability-manifest.json"
    manifest_path.write_text(json.dumps(_manifest()), encoding="utf-8")
    monkeypatch.setattr(main, "AGENT_REACH_MANIFEST_PATH", manifest_path)
    main.initialize_database()
    client = TestClient(main.app)

    first = client.post("/v1/capabilities/agent-reach")
    second = client.post("/v1/capabilities/agent-reach")
    assert first.status_code == 201
    assert second.status_code == 409
    assert len(client.get("/v1/capabilities").json()) == 1
    events = client.get("/v1/audit-events").json()
    assert len([event for event in events if event["event_type"] == "capability.agent_reach_registered_disabled"]) == 1


def test_agent_reach_registration_rejects_missing_disabled_operation(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    manifest = _manifest()
    manifest["disabled_operations"].remove("shell")
    manifest_path = tmp_path / "capability-manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(main, "AGENT_REACH_MANIFEST_PATH", manifest_path)
    main.initialize_database()

    response = TestClient(main.app).post("/v1/capabilities/agent-reach")
    assert response.status_code == 409
    assert TestClient(main.app).get("/v1/capabilities").json() == []


def test_agent_reach_registration_rejects_missing_provenance_field(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    manifest = _manifest()
    manifest["provenance_required"].remove("result_sha256")
    manifest_path = tmp_path / "capability-manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(main, "AGENT_REACH_MANIFEST_PATH", manifest_path)
    main.initialize_database()

    response = TestClient(main.app).post("/v1/capabilities/agent-reach")
    assert response.status_code == 409
    assert TestClient(main.app).get("/v1/capabilities").json() == []
