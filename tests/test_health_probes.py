from fastapi.testclient import TestClient

from app import main


def test_health_probes_report_live_and_ready(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "omega.db")
    with TestClient(main.app) as client:
        live = client.get("/health/live")
        ready = client.get("/health/ready")
    assert live.status_code == 200
    assert live.json()["status"] == "ok"
    assert ready.status_code == 200
    assert ready.json()["status"] == "ready"


def test_readiness_fails_when_required_capability_assets_are_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "omega.db")
    missing = tmp_path / "missing-manifest.json"
    with TestClient(main.app) as client:
        monkeypatch.setattr(main, "AGENT_REACH_MANIFEST_PATH", missing)
        response = client.get("/health/ready")
    assert response.status_code == 503
