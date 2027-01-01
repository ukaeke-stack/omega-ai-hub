from fastapi.testclient import TestClient

from app import main


def test_admin_key_required_when_configured(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    main.initialize_database()
    monkeypatch.setenv("OMEGA_HUB_ADMIN_API_KEY", "test-secret-key")
    monkeypatch.setenv("OMEGA_HUB_ENV", "production")
    client = TestClient(main.app)
    payload = {"name": "Protected", "source_url": "https://github.com/example/protected"}

    assert client.post("/v1/repositories", json=payload).status_code == 401
    assert client.post(
        "/v1/repositories",
        json=payload,
        headers={"X-Omega-Admin-Key": "wrong"},
    ).status_code == 401

    created = client.post(
        "/v1/repositories",
        json=payload,
        headers={"X-Omega-Admin-Key": "test-secret-key"},
    )
    assert created.status_code == 201


def test_production_admin_routes_fail_closed_without_key(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    main.initialize_database()
    monkeypatch.delenv("OMEGA_HUB_ADMIN_API_KEY", raising=False)
    monkeypatch.setenv("OMEGA_HUB_ENV", "production")
    client = TestClient(main.app)

    response = client.post(
        "/v1/repositories",
        json={"name": "Blocked", "source_url": "https://github.com/example/blocked"},
    )
    assert response.status_code == 503
    assert client.get("/v1/audit-events").status_code == 503


def test_health_and_public_discovery_remain_available_without_admin_key(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "hub.db")
    main.initialize_database()
    monkeypatch.delenv("OMEGA_HUB_ADMIN_API_KEY", raising=False)
    monkeypatch.setenv("OMEGA_HUB_ENV", "production")
    client = TestClient(main.app)

    assert client.get("/health").status_code == 200
