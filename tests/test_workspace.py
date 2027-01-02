from fastapi.testclient import TestClient

from app import main, workspace
from app.web import app


def test_renderer_registry_exposes_adaptive_output_modes():
    with TestClient(app) as client:
        response = client.get("/v1/workspace/renderers")
    assert response.status_code == 200
    renderers = {item["id"]: item for item in response.json()["renderers"]}
    assert {"chat", "image", "video", "audio", "model3d", "design", "browser",
            "agent", "code", "research", "avatar", "simulation"} <= set(renderers)
    assert "model3d" in renderers["model3d"]["output_types"]
    assert "avatar_stream" in renderers["avatar"]["output_types"]


def test_task_creation_records_queue_without_claiming_execution(tmp_path, monkeypatch):
    db_path = tmp_path / "workspace.db"
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(workspace, "DB_PATH", db_path)
    with TestClient(app) as client:
        response = client.post("/v1/workspace/tasks", json={
            "title": "Create a 3D house", "prompt": "Generate a house model",
            "renderer_ids": ["model3d", "avatar"]
        })
        assert response.status_code == 201
        task = response.json()
        assert task["state"] == "queued"
        detail = client.get(f"/v1/workspace/tasks/{task['id']}").json()
        assert detail["events"][0]["event_type"] == "task.queued"
        assert detail["artifacts"] == []


def test_capability_requires_renderer_compatibility(tmp_path, monkeypatch):
    db_path = tmp_path / "capability.db"
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(workspace, "DB_PATH", db_path)
    monkeypatch.setenv("OMEGA_HUB_ADMIN_API_KEY", "test-key")
    headers = {"X-Omega-Admin-Key": "test-key"}
    with TestClient(app) as client:
        invalid = client.post("/v1/workspace/capabilities", headers=headers, json={
            "name": "invalid-capability", "version": "1", "output_types": ["model3d"],
            "renderer_ids": ["chat"]
        })
        assert invalid.status_code == 422
        valid = client.post("/v1/workspace/capabilities", headers=headers, json={
            "name": "3d-house", "version": "1.0", "output_types": ["model3d"],
            "renderer_ids": ["model3d"]
        })
        assert valid.status_code == 201
        assert valid.json()["renderer_ids"] == ["model3d"]


def test_event_protocol_enforces_state_and_progress_invariants(tmp_path, monkeypatch):
    db_path = tmp_path / "events.db"
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(workspace, "DB_PATH", db_path)
    monkeypatch.setenv("OMEGA_HUB_ADMIN_API_KEY", "test-key")
    headers = {"X-Omega-Admin-Key": "test-key"}
    with TestClient(app) as client:
        task = client.post("/v1/workspace/tasks", json={
            "title": "Run demonstration", "prompt": "Demonstrate actual model",
            "renderer_ids": ["model3d", "avatar"]
        }).json()
        task_id = task["id"]
        started = client.post(f"/v1/workspace/tasks/{task_id}/events", headers=headers,
            json={"event_type": "task.started", "state": "running", "progress": 10})
        assert started.status_code == 201
        backwards = client.post(f"/v1/workspace/tasks/{task_id}/events", headers=headers,
            json={"event_type": "task.progress", "state": "running", "progress": 5})
        assert backwards.status_code == 409
        completed = client.post(f"/v1/workspace/tasks/{task_id}/events", headers=headers,
            json={"event_type": "task.completed", "state": "succeeded", "progress": 100})
        assert completed.status_code == 201
        after_terminal = client.post(f"/v1/workspace/tasks/{task_id}/events", headers=headers,
            json={"event_type": "task.progress", "state": "running", "progress": 100})
        assert after_terminal.status_code == 409


def test_artifact_rejects_local_filesystem_paths(tmp_path, monkeypatch):
    db_path = tmp_path / "artifacts.db"
    monkeypatch.setattr(main, "DB_PATH", db_path)
    monkeypatch.setattr(workspace, "DB_PATH", db_path)
    monkeypatch.setenv("OMEGA_HUB_ADMIN_API_KEY", "test-key")
    with TestClient(app) as client:
        task = client.post("/v1/workspace/tasks", json={
            "title": "Artifact task", "prompt": "Store result", "renderer_ids": ["image"]
        }).json()
        response = client.post(f"/v1/workspace/tasks/{task['id']}/artifacts",
            headers={"X-Omega-Admin-Key": "test-key"},
            json={"artifact_type": "image", "renderer_id": "image", "title": "Result",
                  "uri": "file:///etc/passwd"})
        assert response.status_code == 422
