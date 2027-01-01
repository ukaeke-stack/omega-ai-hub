from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import skipUnless


@skipUnless(os.environ.get("AGENT_REACH_SOURCE_DIR"), "requires patched frozen Agent Reach source")
class FixedHostHTTPTests(unittest.TestCase):
    def _run(self, code: str):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(env["AGENT_REACH_SOURCE_DIR"]))
        return subprocess.run(
            [sys.executable, "-c", code],
            check=True,
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )

    def test_http_helper_rejects_unapproved_hosts_before_network(self):
        self._run("""
from agent_reach.runtime.run import http_request
from agent_reach.runtime.result import ReachError
try:
    http_request("https://example.org/", timeout=1)
except ReachError:
    pass
else:
    raise AssertionError("unapproved host was not rejected")
""")

    def test_redirect_handler_rejects_unapproved_redirect_target(self):
        self._run("""
import urllib.request
from unittest.mock import patch
from agent_reach.runtime.run import http_request
from agent_reach.runtime.result import ReachError
captured = {}
class Response:
    headers = {}
    def geturl(self):
        return "https://api.github.com/repos/example/repo"
    def read(self, size):
        return b"{}"
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False
class Opener:
    def open(self, request, timeout):
        return Response()
def build(*handlers):
    captured["handlers"] = handlers
    return Opener()
with patch("urllib.request.build_opener", side_effect=build):
    http_request("https://api.github.com/repos/example/repo", timeout=1)
redirect = next(h for h in captured["handlers"] if isinstance(h, urllib.request.HTTPRedirectHandler))
request = urllib.request.Request("https://api.github.com/repos/example/repo")
try:
    redirect.redirect_request(request, None, 302, "Found", {}, "https://attacker.example/steal")
except ReachError:
    pass
else:
    raise AssertionError("redirect to unapproved host was not rejected")
""")

    def test_only_https_default_port_provider_hosts_are_allowed(self):
        self._run("""
from agent_reach.runtime.run import http_request
from agent_reach.runtime.result import ReachError
for url in ("http://api.github.com/", "https://mcp.exa.ai:8443/", "https://api.github.com@attacker.example/"):
    try:
        http_request(url, timeout=1)
    except ReachError:
        continue
    raise AssertionError("unsafe URL accepted: " + url)
""")


if __name__ == "__main__":
    unittest.main()
