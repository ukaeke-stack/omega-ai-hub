from fastapi.testclient import TestClient
from app.web import app

def test_command_center_is_served():
    response = TestClient(app).get("/")
    assert response.status_code == 200
    assert "OMEGA AI HUB" in response.text
    assert "Command Center" in response.text

def test_command_center_assets_are_served():
    response = TestClient(app).get("/assets/app.css")
    assert response.status_code == 200
    assert ".sidebar" in response.text

def test_health_api_remains_available():
    response = TestClient(app).get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
