from __future__ import annotations

import importlib.util
import json
from pathlib import Path

SCRIPT = Path(__file__).parents[2] / "scripts" / "agent_reach" / "audit_channel_surfaces.py"
SPEC = importlib.util.spec_from_file_location("audit_channel_surfaces", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(MODULE)


def test_channel_surface_inventory_detects_browser_and_session_signals(tmp_path: Path) -> None:
    root = tmp_path / "agent_reach" / "channels"
    root.mkdir(parents=True)
    (root / "web.py").write_text(
        "import urllib.request\n"
        "API = 'https://example.test/api'\n"
        "def call():\n    return run_cmd(['tool'])\n",
        encoding="utf-8",
    )
    (root / "social.py").write_text(
        "from browser import cdp\n"
        "def login():\n    session_cookie = 'x'\n    return opencli_call('site', [])\n",
        encoding="utf-8",
    )
    packs = {
        "source": {"commit": "abc"},
        "packs": [
            {"id": "web", "state": "review", "channels": ["web"]},
            {"id": "social", "state": "disabled", "channels": ["social"]},
        ],
    }
    report = MODULE.build_report(tmp_path, packs)
    assert report["channel_count"] == 2
    assert report["channels"]["web"]["literal_url_hosts"] == ["example.test"]
    assert report["channels"]["web"]["static_review_flags"]["subprocess_or_external_tool_surface"]
    assert report["channels"]["social"]["static_review_flags"]["credential_or_session_surface"]
    assert report["channels"]["social"]["static_review_flags"]["browser_or_session_surface"]
    assert report["policy"]["no_install_or_execution"] is True


def test_channel_surface_inventory_rejects_unassigned_source(tmp_path: Path) -> None:
    root = tmp_path / "agent_reach" / "channels"
    root.mkdir(parents=True)
    (root / "web.py").write_text("x = 1\n", encoding="utf-8")
    (root / "untracked.py").write_text("x = 1\n", encoding="utf-8")
    packs = {"source": {"commit": "abc"}, "packs": [{"id": "web", "state": "review", "channels": ["web"]}]}
    try:
        MODULE.build_report(tmp_path, packs)
    except ValueError as exc:
        assert "pack/source mismatch" in str(exc)
    else:
        raise AssertionError("unassigned channel source must fail closed")
