from __future__ import annotations

import importlib.util
import json
from pathlib import Path

SCRIPT = Path(__file__).parents[2] / "scripts" / "agent_reach" / "install_capability_pack.py"
SPEC = importlib.util.spec_from_file_location("install_capability_pack", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(MODULE)


def test_installer_stages_only_allowlisted_public_pack(tmp_path: Path) -> None:
    source = tmp_path / "source"
    (source / "agent_reach" / "channels").mkdir(parents=True)
    (source / "agent_reach" / "runtime").mkdir()
    (source / "agent_reach" / "utils").mkdir()
    (source / "agent_reach" / "channels" / "github.py").write_text(
        "def _api_get(path, timeout):\n    return None\n", encoding="utf-8"
    )
    (source / "agent_reach" / "runtime" / "run.py").write_text(
        "_OMEGA_ALLOWED_HOSTS = frozenset()\n"
        "urllib.request.ProxyHandler({})\n", encoding="utf-8"
    )
    for relative in MODULE.FILES:
        path = source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_text("# test source\n", encoding="utf-8")
    (source / "SNAPSHOT-MANIFEST.json").write_text(json.dumps({
        "source_commit": "6b0b283ef90c6078ba1e49d84bfd8b1b24b05722",
        "automatic_upstream_sync": False,
    }), encoding="utf-8")
    adapter = tmp_path / "adapter.py"
    adapter.write_text("# adapter\n", encoding="utf-8")
    destination = tmp_path / "installed"
    import sys
    from unittest.mock import patch
    with patch.object(sys, "argv", [
        "installer", "--source", str(source), "--pack", MODULE.PACK_ID,
        "--destination", str(destination), "--adapter", str(adapter),
    ]):
        MODULE.main()
    manifest = json.loads((destination / "INSTALL-MANIFEST.json").read_text())
    assert manifest["allowed_channels"] == ["web", "github"]
    assert manifest["third_party_dependencies_installed"] == []
    assert manifest["activation_state"] == "disabled"
    assert not (destination / "agent_reach/channels/twitter.py").exists()
    persistent = tmp_path / "persistent"
    with patch.object(sys, "argv", [
        "installer", "--source", str(source), "--pack", MODULE.PACK_ID,
        "--destination", str(persistent), "--adapter", str(adapter),
        "--installation-type", "persistent_source_stage",
    ]):
        MODULE.main()
    persistent_manifest = json.loads((persistent / "INSTALL-MANIFEST.json").read_text())
    assert persistent_manifest["installation_type"] == "persistent_source_stage"
    assert persistent_manifest["activation_state"] == "disabled"
    assert persistent_manifest["provider_calls_made"] is False


def test_installer_rejects_unreviewed_pack() -> None:
    import sys
    from unittest.mock import patch
    with patch.object(sys, "argv", ["installer", "--source", ".", "--pack", "browser-social",
                                   "--destination", "x", "--adapter", "adapter.py"]):
        try:
            MODULE.main()
        except SystemExit as exc:
            assert "no approved ephemeral installer" in str(exc)
        else:
            raise AssertionError("unreviewed pack must be rejected")
