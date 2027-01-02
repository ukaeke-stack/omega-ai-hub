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

    def test_dns_resolution_rejects_non_global_and_mixed_answers(self):
        self._run("""
import socket
from unittest.mock import patch
from agent_reach.runtime.run import _omega_resolve_public_ip
from agent_reach.runtime.result import ReachError
private = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
mixed = [
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 443)),
]
public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
reserved = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("64:ff9b::a00:1", 443, 0, 0))]
with patch("socket.getaddrinfo", return_value=private):
    try:
        _omega_resolve_public_ip("api.github.com", 443)
    except ReachError:
        pass
    else:
        raise AssertionError("loopback DNS result was accepted")
with patch("socket.getaddrinfo", return_value=mixed):
    try:
        _omega_resolve_public_ip("api.github.com", 443)
    except ReachError:
        pass
    else:
        raise AssertionError("mixed public/private DNS answers were accepted")
with patch("socket.getaddrinfo", return_value=public):
    assert _omega_resolve_public_ip("api.github.com", 443) == "93.184.216.34"
with patch("socket.getaddrinfo", return_value=reserved):
    try:
        _omega_resolve_public_ip("api.github.com", 443)
    except ReachError:
        pass
    else:
        raise AssertionError("reserved NAT64 DNS answer was accepted")
""")

    def test_https_connection_pins_ip_and_preserves_tls_sni(self):
        self._run("""
import socket
from unittest.mock import patch
from agent_reach.runtime.run import _OMEGAPinnedHTTPSConnection
class FakeContext:
    check_hostname = True
    def __init__(self):
        self.calls = []
    def wrap_socket(self, raw_socket, server_hostname):
        self.calls.append((raw_socket, server_hostname))
        return "tls-socket"
context = FakeContext()
connection = _OMEGAPinnedHTTPSConnection(
    "api.github.com", "93.184.216.34", timeout=2, context=context
)
raw_socket = object()
with patch("socket.create_connection", return_value=raw_socket) as connect:
    connection.connect()
connect.assert_called_once_with(("93.184.216.34", 443), 2, None)
assert context.calls == [(raw_socket, "api.github.com")]
assert connection.sock == "tls-socket"
""")

    def test_only_https_default_port_provider_hosts_are_allowed(self):
        self._run("""
from agent_reach.runtime.run import http_request
from agent_reach.runtime.result import ReachError
for url in ("http://api.github.com/", "https://mcp.exa.ai:8443/", "https://api.github.com:0/", "https://api.github.com:/", "https://api.github.com@attacker.example/", "https://api.github.com" + chr(10) + "/"):
    try:
        http_request(url, timeout=1)
    except ReachError:
        continue
    raise AssertionError("unsafe URL accepted: " + url)
""")


    def test_response_limit_cannot_be_overridden_above_five_mib(self):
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
        captured["read_size"] = size
        return b"x" * size
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False
class Opener:
    def open(self, request, timeout):
        return Response()
with patch("urllib.request.build_opener", return_value=Opener()):
    try:
        http_request("https://api.github.com/repos/example/repo", timeout=1, max_bytes=10 * 1024 * 1024)
    except ReachError:
        pass
    else:
        raise AssertionError("oversized response was accepted")
assert captured["read_size"] == 5 * 1024 * 1024 + 1
""")


if __name__ == "__main__":
    unittest.main()
