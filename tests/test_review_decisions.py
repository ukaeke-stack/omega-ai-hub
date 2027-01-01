from fastapi.testclient import TestClient

from app import main


def test_review_decision_is_revision_pinned_and_history_is_append_only(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "review.db")
    monkeypatch.delenv("OMEGA_HUB_ADMIN_API_KEY", raising=False)
    monkeypatch.setenv("OMEGA_HUB_ENV", "development")
    main.initialize_database()
    monkeypatch.setattr(main.intelligence, "verify_github_commit_revision", lambda url, revision: revision)
    client = TestClient(main.app)

    created = client.post(
        "/v1/repositories",
        json={"name": "Review candidate", "source_url": "https://github.com/example/review"},
    )
    repository_id = created.json()["id"]
    revision = "a" * 40

    approved = client.post(
        f"/v1/repositories/{repository_id}/review-decisions",
        json={
            "source_revision": revision,
            "decision": "approve",
            "reviewer": "reviewer@example.test",
            "rationale": "Reviewed source revision and documented deployment constraints.",
        },
    )
    assert approved.status_code == 201
    assert approved.json()["source_revision"] == revision
    assert client.get(f"/v1/repositories/{repository_id}").json()["state"] == "approved"

    rejected = client.post(
        f"/v1/repositories/{repository_id}/review-decisions",
        json={
            "source_revision": "b" * 40,
            "decision": "reject",
            "reviewer": "reviewer@example.test",
            "rationale": "The replacement revision does not meet the required policy controls.",
        },
    )
    assert rejected.status_code == 201
    assert client.get(f"/v1/repositories/{repository_id}").json()["state"] == "disabled"

    history = client.get(f"/v1/repositories/{repository_id}/review-decisions")
    assert history.status_code == 200
    assert [item["decision"] for item in history.json()] == ["approve", "reject"]
    assert [item["source_revision"] for item in history.json()] == [revision, "b" * 40]


def test_review_decision_requires_exact_commit_hash_and_admin_auth(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "review-auth.db")
    main.initialize_database()
    monkeypatch.setenv("OMEGA_HUB_ENV", "production")
    monkeypatch.setenv("OMEGA_HUB_ADMIN_API_KEY", "review-secret")
    client = TestClient(main.app)
    created = client.post(
        "/v1/repositories",
        json={"name": "Protected review", "source_url": "https://github.com/example/protected-review"},
        headers={"X-Omega-Admin-Key": "review-secret"},
    )
    repository_id = created.json()["id"]
    payload = {
        "source_revision": "not-a-commit",
        "decision": "approve",
        "reviewer": "reviewer",
        "rationale": "Reviewed source and deployment constraints carefully.",
    }
    assert client.post(f"/v1/repositories/{repository_id}/review-decisions", json=payload).status_code == 401
    assert client.post(
        f"/v1/repositories/{repository_id}/review-decisions",
        json=payload,
        headers={"X-Omega-Admin-Key": "review-secret"},
    ).status_code == 422
