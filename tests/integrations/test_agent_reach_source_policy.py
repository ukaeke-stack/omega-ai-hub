from __future__ import annotations

import os
import unittest
from pathlib import Path
from unittest import skipUnless


@skipUnless(os.environ.get("AGENT_REACH_SOURCE_DIR"), "requires patched frozen Agent Reach source")
class PatchedSourcePolicyTests(unittest.TestCase):
    def test_github_rest_channel_has_no_credential_fallback(self):
        source = Path(os.environ["AGENT_REACH_SOURCE_DIR"]) / "agent_reach/channels/github.py"
        text = source.read_text(encoding="utf-8")
        self.assertNotIn("from agent_reach.config import Config", text)
        self.assertNotIn("github_token", text)
        self.assertNotIn('headers["Authorization"]', text)

    def test_http_helper_restricts_hosts_redirects_and_proxy_bypass(self):
        source = Path(os.environ["AGENT_REACH_SOURCE_DIR"]) / "agent_reach/runtime/run.py"
        text = source.read_text(encoding="utf-8")
        self.assertIn('"api.github.com", "mcp.exa.ai"', text)
        self.assertIn("class _OMEGARedirectHandler", text)
        self.assertIn("def _omega_resolve_public_ip", text)
        self.assertIn("address.is_global", text)
        self.assertIn("socket.create_connection", text)
        self.assertIn("server_hostname=self.host", text)
        self.assertIn("validate_destination(newurl)", text)
        self.assertIn("max_redirections = 3", text)
        self.assertIn("urllib.request.ProxyHandler({})", text)

    def test_web_and_github_adapter_modules_use_no_optional_channel_imports(self):
        channels = Path(os.environ["AGENT_REACH_SOURCE_DIR"]) / "agent_reach/channels"
        registry = (channels / "__init__.py").read_text(encoding="utf-8")
        self.assertIn("def get_channel(name: str)", registry)
        self.assertNotIn("from .youtube import", registry)
        self.assertNotIn("from .twitter import", registry)
        self.assertNotIn("from .instagram import", registry)


if __name__ == "__main__":
    unittest.main()
