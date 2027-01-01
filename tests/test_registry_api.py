from fastapi.testclient import TestClient

from app import main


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
