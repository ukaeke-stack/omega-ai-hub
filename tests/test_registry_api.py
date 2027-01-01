from fastapi.testclient import TestClient
from fastapi import HTTPException

from app import discovery, main


def test_registry_and_audit_are_persistent(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    main.initialize_database()
    client = TestClient(main.app)

    created = client.post(
        "/v1/repositories",
        json={
            "name": "Example project",
            "source_url": "https://github.com/example/project",
            "description": "Candidate only",
        },
    )
    assert created.status_code == 201
    repository = created.json()
    assert repository["state"] == "candidate"

    capability = client.post(
        "/v1/capabilities",
        json={
            "name": "Example capability",
            "version": "0.1.0",
            "repository_id": repository["id"],
            "contract": {"input": {"type": "object"}},
        },
    )
    assert capability.status_code == 201
    assert capability.json()["repository_id"] == repository["id"]

    listed = client.get("/v1/repositories")
    assert listed.status_code == 200
    assert len(listed.json()) == 1

    events = client.get("/v1/audit-events")
    assert events.status_code == 200
    assert {event["event_type"] for event in events.json()} == {
        "repository.registered",
        "capability.registered",
    }


def test_duplicate_repository_url_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    main.initialize_database()
    client = TestClient(main.app)
    payload = {"name": "One", "source_url": "https://github.com/example/one"}
    assert client.post("/v1/repositories", json=payload).status_code == 201
    duplicate = client.post("/v1/repositories", json=payload)
    assert duplicate.status_code == 409


def test_unknown_capability_state_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    main.initialize_database()
    response = TestClient(main.app).get("/v1/capabilities?state=made_up")
    assert response.status_code == 400


def test_github_search_endpoint_returns_discovery_metadata(monkeypatch):
    expected = {"total_count": 1, "items": [{"full_name": "owner/tool"}]}
    monkeypatch.setattr(discovery, "search_github_repositories", lambda query, limit: expected)
    response = TestClient(main.app).get("/v1/discovery/github/search?query=local+llm&limit=5")
    assert response.status_code == 200
    assert response.json() == expected


def test_github_inspection_rejects_non_github_urls():
    try:
        discovery.parse_github_repo_url("https://example.com/owner/repo")
    except HTTPException as exc:
        assert exc.status_code == 400
    else:
        raise AssertionError("Non-GitHub URL should be rejected")


def test_github_inspection_parses_canonical_repository_url():
    assert discovery.parse_github_repo_url("https://github.com/owner/project.git") == ("owner", "project")


def test_github_search_rejects_blank_query():
    response = TestClient(main.app).get("/v1/discovery/github/search?query=%20%20")
    assert response.status_code == 422


def test_github_import_persists_discovery_evidence_as_candidate(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    main.initialize_database()
    evidence = {
        "full_name": "owner/tool",
        "html_url": "https://github.com/owner/tool",
        "description": "A candidate project",
        "license_spdx_id": "MIT",
        "default_branch": "main",
        "detected_runtime_hints": ["python"],
        "not_checked": ["source-code vulnerabilities"],
    }
    monkeypatch.setattr(discovery, "inspect_github_repository", lambda url: evidence)
    client = TestClient(main.app)

    response = client.post(
        "/v1/discovery/github/import",
        params={"url": "https://github.com/owner/tool"},
    )
    assert response.status_code == 201
    result = response.json()
    assert result["state"] == "candidate"
    assert result["name"] == "owner/tool"
    assert result["evaluation"]["discovery"]["not_checked"] == ["source-code vulnerabilities"]
    events = client.get("/v1/audit-events").json()
    assert events[0]["event_type"] == "repository.imported_from_github"
