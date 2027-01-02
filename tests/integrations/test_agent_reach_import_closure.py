from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path, PurePosixPath
from unittest import skipUnless


@skipUnless(os.environ.get("AGENT_REACH_SOURCE_DIR"), "requires the patched frozen source tree")
class ImportClosureTests(unittest.TestCase):
    def test_web_and_github_load_in_stdlib_only_python_without_optional_imports(self):
        source = Path(os.environ["AGENT_REACH_SOURCE_DIR"])
        script = """
import json, sys
from agent_reach.channels import get_channel
assert get_channel("web") is not None
assert get_channel("github") is not None
print(json.dumps(sorted(sys.modules)))
"""
        env = dict(os.environ)
        env["PYTHONPATH"] = str(source)
        env.pop("GH_TOKEN", None)
        env.pop("GITHUB_TOKEN", None)
        result = subprocess.run(
            [sys.executable, "-S", "-c", script],
            check=True,
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        loaded = set(json.loads(result.stdout.strip().splitlines()[-1]))
        forbidden = (
            "agent_reach.channels.youtube",
            "agent_reach.channels.twitter",
            "agent_reach.channels.instagram",
            "agent_reach.channels.facebook",
            "agent_reach.channels.reddit",
            "agent_reach.channels.bilibili",
            "agent_reach.channels.linkedin",
            "agent_reach.cli",
            "agent_reach.config",
            "yt_dlp",
            "requests",
            "loguru",
            "yaml",
            "playwright",
            "selenium",
        )
        for name in forbidden:
            with self.subTest(module=name):
                self.assertNotIn(name, loaded)

    @skipUnless(os.environ.get("AGENT_REACH_BUNDLE_ZIP"), "requires the generated OMEGA source bundle")
    def test_built_bundle_adapter_starts_without_site_packages_and_keeps_denials(self):
        archive = Path(os.environ["AGENT_REACH_BUNDLE_ZIP"])
        script = """
import json, os, sys, tempfile
from pathlib import Path
from omega.adapter import AdapterPolicyError, _assert_credential_free_github, _channel, read_web
assert _channel("web") is not None
assert _channel("github") is not None
_assert_credential_free_github()
try:
    read_web("https://example.com")
except AdapterPolicyError:
    pass
else:
    raise AssertionError("arbitrary URL reading must remain disabled")
os.environ["GH_TOKEN"] = "test-only-invalid-token"
try:
    _assert_credential_free_github()
except AdapterPolicyError:
    pass
else:
    raise AssertionError("ambient GitHub credentials must be rejected")
os.environ.pop("GH_TOKEN")
with tempfile.TemporaryDirectory() as home:
    config = Path(home) / ".agent-reach" / "config.yaml"
    config.parent.mkdir()
    config.write_text("github_token: must-not-be-read", encoding="utf-8")
    os.environ["HOME"] = home
    try:
        _assert_credential_free_github()
    except AdapterPolicyError:
        pass
    else:
        raise AssertionError("persisted Agent Reach credentials must be rejected")
print(json.dumps(sorted(sys.modules)))
"""
        with tempfile.TemporaryDirectory(prefix="omega-agent-reach-bundle-") as temp:
            destination = Path(temp)
            with zipfile.ZipFile(archive) as bundle:
                for name in bundle.namelist():
                    member = PurePosixPath(name)
                    if member.is_absolute() or ".." in member.parts:
                        self.fail(f"unsafe path in generated bundle: {name}")
                bundle.extractall(destination)
            env = dict(os.environ)
            env["PYTHONPATH"] = str(destination)
            env.pop("GH_TOKEN", None)
            env.pop("GITHUB_TOKEN", None)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            result = subprocess.run(
                [sys.executable, "-S", "-c", script],
                check=True,
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
            )
        loaded = set(json.loads(result.stdout.strip().splitlines()[-1]))
        forbidden = (
            "agent_reach.channels.youtube",
            "agent_reach.channels.twitter",
            "agent_reach.channels.instagram",
            "agent_reach.channels.facebook",
            "agent_reach.channels.reddit",
            "agent_reach.channels.bilibili",
            "agent_reach.channels.linkedin",
            "agent_reach.cli",
            "agent_reach.config",
            "yt_dlp",
            "requests",
            "loguru",
            "yaml",
            "playwright",
            "selenium",
        )
        for name in forbidden:
            with self.subTest(module=name):
                self.assertNotIn(name, loaded)


if __name__ == "__main__":
    unittest.main()
