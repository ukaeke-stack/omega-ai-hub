from __future__ import annotations

import json
import os
from pathlib import Path


def test_all_agent_reach_channels_are_preserved_in_separate_disabled_packs():
    path = Path(__file__).parents[2] / "integrations" / "agent_reach" / "capability-packs.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    assert manifest["policy"]["preserve_all_upstream_channels"] is True
    assert manifest["policy"]["install_only_dependencies_for_approved_pack"] is True
    assert manifest["policy"]["each_pack_requires_separate_security_review"] is True
    channels = [channel for pack in manifest["packs"] for channel in pack["channels"]]
    assert len(channels) == 14
    assert len(set(channels)) == 14
    assert set(channels) == {
        "github", "twitter", "youtube", "reddit", "facebook", "instagram",
        "bilibili", "xiaohongshu", "linkedin", "boss", "v2ex", "xueqiu",
        "xiaoyuzhou", "web",
    }
    assert all(pack["state"] != "enabled" for pack in manifest["packs"])
    assert manifest["packs"][0]["current_omega_adapter"] is True
    assert all(pack["current_omega_adapter"] is False for pack in manifest["packs"][1:])
    assert "Groq API key for transcription" in manifest["packs"][3]["likely_components"]
    source_root = os.environ.get("AGENT_REACH_SOURCE_DIR")
    if source_root:
        channels_dir = Path(source_root) / "agent_reach" / "channels"
        assert all((channels_dir / f"{name}.py").is_file() for name in channels)
        assert (channels_dir / "__init__.py").is_file()
    assert "yt-dlp for YouTube" in manifest["packs"][2]["likely_components"]
