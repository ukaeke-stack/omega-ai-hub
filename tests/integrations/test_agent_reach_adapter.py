from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import patch

import pytest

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


def test_web_search_reuses_existing_channel_and_records_provenance():
    with patch.object(adapter, "_channel", return_value=FakeWeb()) as channel:
        result = adapter.search_web("public docs", limit=2)
    channel.assert_called_once_with("web")
    assert result["items"][0]["title"] == "public docs"
    assert result["provenance"]["source_commit"] == adapter.SOURCE_COMMIT
    assert len(result["provenance"]["result_sha256"]) == 64


def test_web_read_reuses_existing_reader():
    with patch.object(adapter, "_channel", return_value=FakeWeb()):
        assert adapter.read_web("https://example.org")["items"][0]["url"] == "https://example.org"


def test_github_forces_existing_rest_backend_without_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    with patch.object(adapter, "_channel", return_value=FakeGitHub()):
        assert adapter.search_github("public repo")["channel"] == "github"


def test_github_rejects_environment_credentials(monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "must-not-be-used")
    with pytest.raises(adapter.AdapterPolicyError):
        adapter.search_github("public repo")


@pytest.mark.parametrize("limit", [0, 11, True, "5", None])
def test_rejects_invalid_limits(limit):
    with pytest.raises(adapter.AdapterPolicyError):
        adapter.search_web("public docs", limit=limit)


@pytest.mark.parametrize("timeout", [0, 31, True, "10"])
def test_rejects_invalid_timeouts(timeout):
    with pytest.raises(adapter.AdapterPolicyError):
        adapter.search_web("public docs", timeout=timeout)


def test_rejects_empty_or_oversized_query():
    with pytest.raises(adapter.AdapterPolicyError):
        adapter.search_web(" ")
    with pytest.raises(adapter.AdapterPolicyError):
        adapter.search_web("x" * (adapter.MAX_QUERY_CHARS + 1))


def test_github_rejects_persisted_agent_reach_config(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    config = tmp_path / ".agent-reach"
    config.mkdir()
    (config / "config.yaml").write_text("github_token: forbidden", encoding="utf-8")
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    with pytest.raises(adapter.AdapterPolicyError):
        adapter.search_github("public repo")
