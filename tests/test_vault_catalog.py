import json
import re
from pathlib import Path


CATALOG = Path(__file__).parents[1] / "vault" / "catalog.json"


def load_catalog():
    return json.loads(CATALOG.read_text(encoding="utf-8"))


def test_vault_source_ids_and_destinations_are_unique():
    sources = load_catalog()["sources"]
    ids = [source["id"] for source in sources]
    destinations = [source["destination_repository"] for source in sources]
    assert len(ids) == len(set(ids))
    assert len(destinations) == len(set(destinations))


def test_approved_sources_have_pinned_git_commit_and_github_origin():
    for source in load_catalog()["sources"]:
        if source["copy_status"] != "approved_for_snapshot_pending_worker":
            continue
        assert re.fullmatch(r"[0-9a-f]{40}", source["source_commit"])
        assert source["upstream_url"].startswith("https://github.com/")
        assert source["upstream_url"].endswith(".git")
        assert source["license_path"]


def test_vault_destinations_are_owned_by_omega_account():
    for source in load_catalog()["sources"]:
        assert source["destination_repository"].startswith("ukaeke-stack/omega-vault-")


def test_deferred_open_webui_is_not_in_manual_copy_workflow_scope():
    source = next(item for item in load_catalog()["sources"] if item["id"] == "open-webui")
    assert source["copy_status"] == "deferred_large_repository_and_license_review"


def test_user_owned_open_generative_ai_is_not_misclassified_as_upstream():
    excluded = load_catalog()["excluded_owned_projects"]
    assert any(item["repository"] == "ukaeke-stack/open-generative-ai" for item in excluded)

def test_verified_snapshot_has_a_pinned_vault_commit():
    for source in load_catalog()["sources"]:
        if source["copy_status"] == "snapshot_verified":
            assert re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", source["vault_commit"])
            assert source["upstream_sync"] is False
