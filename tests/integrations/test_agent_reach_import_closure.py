from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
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


if __name__ == "__main__":
    unittest.main()
