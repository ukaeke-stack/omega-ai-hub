import pytest
import json

from fastapi.testclient import TestClient

from app import main
from app.worker_leases import LeaseError, acknowledge_cancellation, claim_next_job, heartbeat


def _free_candidate_analysis(url, revision=None):
    return {
        "repository": {"license_spdx_id": "MIT"},
        "readme_text": "Install and run locally without an external account or paid API.",
        "readme_evidence": {"status": "read"},
        "source_revision": revision,
    }


def _fake_job_artifacts(repository, revision, review_decision_id, job_id, now):
    return (
        {
            "destination_repository": "ukaeke-stack/omega-vault-agent-reach",
            "vault_commit": "b" * 40,
            "source_commit": revision,
            "upstream_sync": False,
            "source_archive_sha256": "c" * 64,
        },
        b"test-archive",
        json.dumps({"key_id": "test-key", "job": {"job_id": job_id}, "signature": "test"}),
    )


def test_review_decision_is_revision_pinned_and_history_is_append_only(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "review.db")
    monkeypatch.delenv("OMEGA_HUB_ADMIN_API_KEY", raising=False)
    monkeypatch.setenv("OMEGA_HUB_ENV", "development")
    main.initialize_database()
    monkeypatch.setattr(main.intelligence, "verify_github_commit_revision", lambda url, revision: revision)
    monkeypatch.setattr(main.intelligence, "analyze_github_repository", _free_candidate_analysis)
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


def test_installation_job_requires_latest_approval_for_exact_revision(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "jobs.db")
    monkeypatch.delenv("OMEGA_HUB_ADMIN_API_KEY", raising=False)
    monkeypatch.setenv("OMEGA_HUB_ENV", "development")
    main.initialize_database()
    monkeypatch.setattr(main.intelligence, "verify_github_commit_revision", lambda url, revision: revision)
    monkeypatch.setattr(main.intelligence, "analyze_github_repository", _free_candidate_analysis)
    client = TestClient(main.app)
    repository = client.post(
        "/v1/repositories",
        json={"name": "Install candidate", "source_url": "https://github.com/Panniantong/Agent-Reach"},
    ).json()
    repository_id = repository["id"]
    revision = "6b0b283ef90c6078ba1e49d84bfd8b1b24b05722"
    payload = {"source_revision": revision, "requested_by": "operator@example.test"}

    assert client.post(
        f"/v1/repositories/{repository_id}/installation-jobs", json=payload
    ).status_code == 409

    approved = client.post(
        f"/v1/repositories/{repository_id}/review-decisions",
        json={
            "source_revision": revision,
            "decision": "approve",
            "reviewer": "reviewer@example.test",
            "rationale": "Reviewed this immutable source revision and its declared dependencies.",
        },
    )
    assert approved.status_code == 201
    # Approval alone is insufficient: the exact source revision must first be
    # preserved in a standalone OMEGA-controlled repository.
    assert client.post(f"/v1/repositories/{repository_id}/installation-jobs", json=payload).status_code == 409

    main.VAULT_CATALOG_PATH = tmp_path / "vault-catalog.json"
    main.VAULT_CATALOG_PATH.write_text(json.dumps({"owner": "ukaeke-stack", "sources": []}), encoding="utf-8")
    assert client.post(f"/v1/repositories/{repository_id}/installation-jobs", json=payload).status_code == 409
    vault_catalog = {
        "owner": "ukaeke-stack",
        "sources": [{
            "upstream_url": "https://github.com/Panniantong/Agent-Reach.git",
            "source_commit": revision,
            "copy_status": "verified_snapshot",
            "destination_repository": "ukaeke-stack/omega-vault-agent-reach",
            "vault_commit": "5af4126c3dd563fcb2e6bc13ec763218510569e7",
            "upstream_sync": False,
        }]
    }
    main.VAULT_CATALOG_PATH.write_text(json.dumps(vault_catalog), encoding="utf-8")
    monkeypatch.setattr(main, "_prepare_agent_reach_job_artifacts", _fake_job_artifacts)
    queued = client.post(f"/v1/repositories/{repository_id}/installation-jobs", json=payload)
    assert queued.status_code == 201
    job = queued.json()
    assert job["status"] == "queued"
    assert job["source_revision"] == revision
    assert job["review_decision_id"] == approved.json()["id"]
    events = client.get(f"/v1/installation-jobs/{job['id']}/events")
    assert events.status_code == 200
    assert [event["event_type"] for event in events.json()] == ["queued"]
    assert events.json()[0]["detail"]["vault_destination"] == "ukaeke-stack/omega-vault-agent-reach"
    assert client.post(f"/v1/repositories/{repository_id}/installation-jobs", json=payload).status_code == 409

    # A later non-approval for the same SHA revokes eligibility for new jobs.
    later = client.post(
        f"/v1/repositories/{repository_id}/review-decisions",
        json={
            "source_revision": revision,
            "decision": "request_changes",
            "reviewer": "reviewer@example.test",
            "rationale": "Additional evidence is required before this revision can be installed.",
        },
    )
    assert later.status_code == 201
    assert client.post(f"/v1/repositories/{repository_id}/installation-jobs", json=payload).status_code == 409
    listed = client.get("/v1/installation-jobs")
    assert listed.status_code == 200
    assert len(listed.json()) == 1
    assert listed.json()[0]["status"] == "cancelled"
    per_repository = client.get(f"/v1/repositories/{repository_id}/installation-jobs")
    assert per_repository.status_code == 200
    assert [item["id"] for item in per_repository.json()] == [job["id"]]


def test_rejection_cancels_only_jobs_for_the_exact_source_revision(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "job-revocation.db")
    monkeypatch.delenv("OMEGA_HUB_ADMIN_API_KEY", raising=False)
    monkeypatch.setenv("OMEGA_HUB_ENV", "development")
    main.initialize_database()
    monkeypatch.setattr(main.intelligence, "verify_github_commit_revision", lambda url, revision: revision)
    monkeypatch.setattr(main.intelligence, "analyze_github_repository", _free_candidate_analysis)
    monkeypatch.setattr(main, "_prepare_agent_reach_job_artifacts", _fake_job_artifacts)
    client = TestClient(main.app)
    first_repository = client.post(
        "/v1/repositories",
        json={"name": "First candidate", "source_url": "https://github.com/example/first"},
    ).json()
    second_repository = client.post(
        "/v1/repositories",
        json={"name": "Second candidate", "source_url": "https://github.com/example/second"},
    ).json()

    first_revision = "d" * 40
    second_revision = "e" * 40
    main.VAULT_CATALOG_PATH = tmp_path / "vault-catalog.json"
    main.VAULT_CATALOG_PATH.write_text(json.dumps({
        "owner": "ukaeke-stack",
        "sources": [
            {
                "upstream_url": "https://github.com/example/first",
                "source_commit": first_revision,
                "copy_status": "snapshot_verified",
                "destination_repository": "ukaeke-stack/omega-vault-first",
                "upstream_sync": False,
                "source_archive_sha256": "b" * 64,
            },
            {
                "upstream_url": "https://github.com/example/second",
                "source_commit": second_revision,
                "copy_status": "snapshot_verified",
                "destination_repository": "ukaeke-stack/omega-vault-second",
                "upstream_sync": False,
                "source_archive_sha256": "c" * 64,
            },
        ]
    }), encoding="utf-8")

    def approve_and_queue(repository_id, revision):
        approved = client.post(
            f"/v1/repositories/{repository_id}/review-decisions",
            json={
                "source_revision": revision,
                "decision": "approve",
                "reviewer": "reviewer",
                "rationale": "Reviewed this exact immutable revision and its execution requirements.",
            },
        )
        assert approved.status_code == 201
        queued = client.post(
            f"/v1/repositories/{repository_id}/installation-jobs",
            json={"source_revision": revision, "requested_by": "operator"},
        )
        assert queued.status_code == 201
        return queued.json()["id"]

    first_job = approve_and_queue(first_repository["id"], first_revision)
    second_job = approve_and_queue(second_repository["id"], second_revision)

    rejected = client.post(
        f"/v1/repositories/{first_repository['id']}/review-decisions",
        json={
            "source_revision": first_revision,
            "decision": "reject",
            "reviewer": "reviewer",
            "rationale": "This revision requires a paid external service and is not eligible.",
        },
    )
    assert rejected.status_code == 201
    jobs = {item["id"]: item for item in client.get("/v1/installation-jobs").json()}
    assert jobs[first_job]["status"] == "cancelled"
    assert jobs[second_job]["status"] == "queued"
    first_events = client.get(f"/v1/installation-jobs/{first_job}/events").json()
    second_events = client.get(f"/v1/installation-jobs/{second_job}/events").json()
    assert [event["event_type"] for event in first_events] == ["queued", "cancelled_by_review"]
    assert [event["event_type"] for event in second_events] == ["queued"]



def test_approval_is_blocked_when_free_policy_detects_paid_api_requirement(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "blocked-approval.db")
    monkeypatch.delenv("OMEGA_HUB_ADMIN_API_KEY", raising=False)
    monkeypatch.setenv("OMEGA_HUB_ENV", "development")
    main.initialize_database()
    monkeypatch.setattr(main.intelligence, "verify_github_commit_revision", lambda url, revision: revision)
    monkeypatch.setattr(
        main.intelligence,
        "analyze_github_repository",
        lambda url, revision=None: {
            "repository": {"license_spdx_id": "Apache-2.0"},
            "readme_text": "You must provide an OpenAI API key. A paid subscription is required.",
            "readme_evidence": {"status": "read"},
        },
    )
    client = TestClient(main.app)
    repository = client.post(
        "/v1/repositories",
        json={"name": "Paid dependency", "source_url": "https://github.com/example/paid-dependency"},
    ).json()
    response = client.post(
        f"/v1/repositories/{repository['id']}/review-decisions",
        json={
            "source_revision": "f" * 40,
            "decision": "approve",
            "reviewer": "reviewer",
            "rationale": "Attempting to approve a repository that requires a paid provider API.",
        },
    )
    assert response.status_code == 409
    assert response.json()["detail"]["free_self_hosted_policy"]["decision"] == "blocked"
    history = client.get(f"/v1/repositories/{repository['id']}/review-decisions")
    assert history.status_code == 200
    assert history.json() == []


def test_installation_job_event_history_is_append_only(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "job-events.db")
    main.initialize_database()
    with main.db() as connection:
        connection.execute(
            "INSERT INTO repositories (id,name,source_url,created_at,updated_at) VALUES (?,?,?,?,?)",
            ("repo", "Repo", "https://github.com/example/repo", main.utc_now(), main.utc_now()),
        )
        connection.execute(
            "INSERT INTO review_decisions (id,repository_id,source_revision,decision,reviewer,rationale,created_at) VALUES (?,?,?,?,?,?,?)",
            ("review", "repo", "a" * 40, "approve", "reviewer", "Reviewed immutable source revision.", main.utc_now()),
        )
        connection.execute(
            "INSERT INTO installation_jobs (id,repository_id,source_revision,review_decision_id,requested_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?)",
            ("job", "repo", "a" * 40, "review", "operator", main.utc_now(), main.utc_now()),
        )
        main.record_installation_job_event(connection, "job", "queued", {"source_revision": "a" * 40})
        with pytest.raises(Exception, match="append-only"):
            connection.execute("UPDATE installation_job_events SET event_type='tampered' WHERE job_id='job'")
        with pytest.raises(Exception, match="append-only"):
            connection.execute("DELETE FROM installation_job_events WHERE job_id='job'")


def test_review_revocation_requests_active_worker_cancellation_atomically(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "active-lease-revocation.db")
    monkeypatch.delenv("OMEGA_HUB_ADMIN_API_KEY", raising=False)
    monkeypatch.setenv("OMEGA_HUB_ENV", "development")
    main.initialize_database()
    monkeypatch.setattr(main.intelligence, "verify_github_commit_revision", lambda url, revision: revision)
    monkeypatch.setattr(main.intelligence, "analyze_github_repository", _free_candidate_analysis)
    monkeypatch.setattr(main, "_prepare_agent_reach_job_artifacts", _fake_job_artifacts)
    client = TestClient(main.app)

    repository = client.post(
        "/v1/repositories",
        json={"name": "Active lease candidate", "source_url": "https://github.com/example/active-lease"},
    ).json()
    revision = "9" * 40
    main.VAULT_CATALOG_PATH = tmp_path / "vault-catalog.json"
    main.VAULT_CATALOG_PATH.write_text(json.dumps({
        "owner": "ukaeke-stack",
        "sources": [{
            "upstream_url": "https://github.com/example/active-lease",
            "source_commit": revision,
            "copy_status": "snapshot_verified",
            "destination_repository": "ukaeke-stack/omega-vault-active-lease",
            "upstream_sync": False,
            "source_archive_sha256": "d" * 64,
        }],
    }), encoding="utf-8")

    approved = client.post(
        f"/v1/repositories/{repository['id']}/review-decisions",
        json={
            "source_revision": revision,
            "decision": "approve",
            "reviewer": "reviewer",
            "rationale": "Reviewed the exact source revision and its deployment boundaries.",
        },
    )
    assert approved.status_code == 201
    queued = client.post(
        f"/v1/repositories/{repository['id']}/installation-jobs",
        json={"source_revision": revision, "requested_by": "operator"},
    )
    assert queued.status_code == 201
    job_id = queued.json()["id"]

    with main.db() as connection:
        claimed = claim_next_job(connection, "worker-test")
    assert claimed is not None
    assert claimed.job_id == job_id

    revoked = client.post(
        f"/v1/repositories/{repository['id']}/review-decisions",
        json={
            "source_revision": revision,
            "decision": "request_changes",
            "reviewer": "reviewer",
            "rationale": "The approval is revoked pending additional security evidence.",
        },
    )
    assert revoked.status_code == 201

    with main.db() as connection:
        lease = connection.execute(
            "SELECT state, cancellation_requested FROM worker_leases WHERE job_id=?",
            (job_id,),
        ).fetchone()
        assert lease["state"] == "claimed"
        assert lease["cancellation_requested"] == 1
        with pytest.raises(LeaseError, match="approval is no longer current"):
            heartbeat(
                connection, job_id, claimed.worker_id,
                claimed.lease_token, claimed.lease_generation,
            )
        # Revocation requests a stop but does not claim the worker has stopped.
        acknowledge_cancellation(
            connection, job_id, claimed.worker_id,
            claimed.lease_token, claimed.lease_generation,
        )
        terminal = connection.execute(
            "SELECT state, token_sha256, worker_id FROM worker_leases WHERE job_id=?",
            (job_id,),
        ).fetchone()
        assert terminal["state"] == "cancelled"
        assert terminal["token_sha256"] is None
        assert terminal["worker_id"] is None
