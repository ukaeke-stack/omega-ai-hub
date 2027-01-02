from __future__ import annotations

import json
from pathlib import Path


def test_agent_reach_capability_manifest_is_disabled_read_only_and_bounded():
    path = Path(__file__).parents[2] / "integrations" / "agent_reach" / "capability-manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    assert manifest["state"] == "disabled"
    assert manifest["requires_admin_approval"] is True
    assert manifest["read_only"] is True
    assert manifest["credential_free"] is True
    assert manifest["runtime"] == {
        "installed": False,
        "provider_calls_tested": False,
        "worker_api_wired": False,
    }
    assert {op["id"] for op in manifest["operations"]} == {
        "web.search", "github.search", "github.read"
    }
    assert all(op["access"] == "read" for op in manifest["operations"])
    assert "web.read_url" not in {op["id"] for op in manifest["operations"]}
    network = manifest["network_policy"]
    assert network["default"] == "deny"
    assert network["allowlist"] == [
        {"host": "api.github.com", "port": 443},
        {"host": "mcp.exa.ai", "port": 443},
    ]
    assert network["dns_policy"] == "resolve_validate_pin_per_redirect"
    assert network["egress_firewall_required"] is True
    assert "result_sha256" in manifest["provenance_required"]
