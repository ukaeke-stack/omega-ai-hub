from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE_PATH = Path(__file__).parents[2] / "integrations" / "agent_reach" / "adapter.py"
SPEC = importlib.util.spec_from_file_location("omega_agent_reach_adapter", MODULE_PATH)
adapter = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(adapter)


class FakeWeb:
    def _exa_search(self, **kwargs):
        return [{"title": kwargs["query"]}]

    def _jina_read(self, **kwargs):
        return [{"url": kwargs["target"]}]


class FakeGitHub:
    def _api_search(self, **kwargs):
        return [{"title": kwargs["query"]}]


class AdapterTests(unittest.TestCase):
    def test_web_search_reuses_channel_and_records_provenance(self):
        with patch.object(adapter, "_channel", return_value=FakeWeb()) as channel:
            result = adapter.search_web("public docs", limit=2)
        channel.assert_called_once_with("web")
        self.assertEqual(result["items"][0]["title"], "public docs")
        provenance = result["provenance"]
        self.assertEqual(provenance["source_repository"], "https://github.com/Panniantong/Agent-Reach")
        self.assertEqual(provenance["source_commit"], "6b0b283ef90c6078ba1e49d84bfd8b1b24b05722")
        self.assertEqual(provenance["vault_repository"], "ukaeke-stack/omega-vault-agent-reach")
        self.assertEqual(provenance["vault_commit"], "5af4126c3dd563fcb2e6bc13ec763218510569e7")
        self.assertEqual(provenance["channel"], "web")
        self.assertEqual(provenance["operation"], "web.search")
        self.assertTrue(provenance["request_id"])
        self.assertEqual(len(provenance["result_sha256"]), 64)

    def test_result_rejects_non_object_or_oversized_item_lists(self):
        with self.assertRaises(adapter.AdapterPolicyError):
            adapter._result("web", "search", [{"ok": True}] * (adapter.MAX_RESULTS + 1))
        with self.assertRaises(adapter.AdapterPolicyError):
            adapter._result("web", "search", ["not-an-object"])
        with self.assertRaises(adapter.AdapterPolicyError):
            adapter._result("web", "search", [{"large": "x" * adapter.MAX_RESULT_BYTES}])

    def test_result_rejects_non_json_values(self):
        with self.assertRaises(adapter.AdapterPolicyError):
            adapter._result("web", "search", [{"not_json": object()}])
        with self.assertRaises(adapter.AdapterPolicyError):
            adapter._result("web", "search", [{"not_finite": float("nan")}])

    def test_web_url_read_is_disabled_pending_remote_reader_security_review(self):
        with self.assertRaises(adapter.AdapterPolicyError):
            adapter.read_web("https://example.org")

    def test_github_forces_rest_backend_without_credentials(self):
        with tempfile.TemporaryDirectory() as home:
            with patch.object(Path, "home", return_value=Path(home)):
                with patch.dict("os.environ", {}, clear=True):
                    with patch.object(adapter, "_channel", return_value=FakeGitHub()):
                        result = adapter.search_github("public repo")
        self.assertEqual(result["channel"], "github")


    def test_github_read_uses_existing_parser_and_rest_method(self):
        import sys
        import types
        fake_package = types.ModuleType("agent_reach")
        fake_channels = types.ModuleType("agent_reach.channels")
        fake_github_module = types.ModuleType("agent_reach.channels.github")
        fake_github_module._parse_target = lambda value: ("public", "repo", 7)
        fake_channels.__path__ = []
        fake_package.__path__ = []
        github = FakeGitHub()
        github._api_read = lambda **kwargs: [{"target": kwargs["target"]}]
        with tempfile.TemporaryDirectory() as home:
            with patch.object(Path, "home", return_value=Path(home)):
                with patch.dict("os.environ", {}, clear=True):
                    with patch.dict(sys.modules, {
                        "agent_reach": fake_package,
                        "agent_reach.channels": fake_channels,
                        "agent_reach.channels.github": fake_github_module,
                    }):
                        with patch.object(adapter, "_channel", return_value=github):
                            result = adapter.read_github("https://github.com/public/repo/issues/7")
        self.assertEqual(result["items"][0]["target"], "public/repo/issues/7")

    def test_github_rejects_environment_credentials(self):
        with patch.dict("os.environ", {"GH_TOKEN": "must-not-be-used"}):
            with self.assertRaises(adapter.AdapterPolicyError):
                adapter.search_github("public repo")

    def test_github_rejects_persisted_config(self):
        with tempfile.TemporaryDirectory() as home:
            config = Path(home) / ".agent-reach"
            config.mkdir()
            (config / "config.yaml").write_text("github_token: forbidden", encoding="utf-8")
            with patch.object(Path, "home", return_value=Path(home)):
                with patch.dict("os.environ", {}, clear=True):
                    with self.assertRaises(adapter.AdapterPolicyError):
                        adapter.search_github("public repo")

    def test_invalid_limits_are_rejected(self):
        for value in (0, 11, True, "5", None):
            with self.subTest(value=value):
                with self.assertRaises(adapter.AdapterPolicyError):
                    adapter.search_web("public docs", limit=value)

    def test_invalid_timeouts_are_rejected(self):
        for value in (0, 31, True, "10"):
            with self.subTest(value=value):
                with self.assertRaises(adapter.AdapterPolicyError):
                    adapter.search_web("public docs", timeout=value)

    def test_empty_and_oversized_queries_are_rejected(self):
        for value in (" ", "x" * (adapter.MAX_QUERY_CHARS + 1)):
            with self.subTest(length=len(value)):
                with self.assertRaises(adapter.AdapterPolicyError):
                    adapter.search_web(value)


if __name__ == "__main__":
    unittest.main()
