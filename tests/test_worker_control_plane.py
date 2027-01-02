import sqlite3
from types import SimpleNamespace

import pytest

from worker import control_plane
from worker.control_plane import (
    WorkerControlError, claim_for_authenticated_worker,
    heartbeat_for_authenticated_worker, transition_for_authenticated_worker,
)


def test_claim_is_bound_to_registry_identity_pack_and_fixed_vault(monkeypatch):
    seen = {}
    worker = SimpleNamespace(
        worker_id="gha-123-1", pool="ci-ephemeral",
        allowed_capability_packs=("public-web-github-read",),
    )
    monkeypatch.setattr(control_plane, "authenticate_worker_peer",
                        lambda *args, **kwargs: worker)

    def claim(connection, worker_id, **kwargs):
        seen.update(worker_id=worker_id, **kwargs)
        return None

    monkeypatch.setattr(control_plane, "claim_next_job", claim)
    result = claim_for_authenticated_worker(
        sqlite3.connect(":memory:"), b"verified-cert", b"trusted-ca",
        capability_pack="public-web-github-read", required_pool="ci-ephemeral",
    )
    assert result.worker is worker and result.job is None
    assert seen == {
        "worker_id": "gha-123-1",
        "lease_seconds": 900,
        "vault_repository": "ukaeke-stack/omega-vault-agent-reach",
        "require_artifact": True,
    }


def test_unknown_capability_pack_cannot_claim(monkeypatch):
    worker = SimpleNamespace(
        worker_id="gha-123-1", pool="ci-ephemeral",
        allowed_capability_packs=("unknown-pack",),
    )
    monkeypatch.setattr(control_plane, "authenticate_worker_peer",
                        lambda *args, **kwargs: worker)
    monkeypatch.setattr(control_plane, "claim_next_job",
                        lambda *args, **kwargs: pytest.fail("Must not claim jobs"))
    with pytest.raises(WorkerControlError, match="no enabled vault mapping"):
        claim_for_authenticated_worker(
            sqlite3.connect(":memory:"), b"cert", b"ca",
            capability_pack="unknown-pack", required_pool="ci-ephemeral",
        )


def test_lease_mutations_use_registry_worker_identity(monkeypatch):
    seen = {}
    worker = SimpleNamespace(
        worker_id="gha-123-1", pool="ci-ephemeral",
        allowed_capability_packs=("public-web-github-read",),
    )
    monkeypatch.setattr(control_plane, "authenticate_worker_peer",
                        lambda *args, **kwargs: worker)

    def heartbeat(connection, job_id, worker_id, token, generation, *, lease_seconds):
        seen["heartbeat"] = (job_id, worker_id, token, generation, lease_seconds)
        return "expiry"

    def transition(connection, job_id, worker_id, token, generation, target):
        seen["transition"] = (job_id, worker_id, token, generation, target)

    monkeypatch.setattr(control_plane, "heartbeat", heartbeat)
    monkeypatch.setattr(control_plane, "transition_job", transition)
    connection = sqlite3.connect(":memory:")
    expiry = heartbeat_for_authenticated_worker(
        connection, b"cert", b"ca", capability_pack="public-web-github-read",
        required_pool="ci-ephemeral", job_id="job-1", lease_token="secret",
        lease_generation=7,
    )
    transition_for_authenticated_worker(
        connection, b"cert", b"ca", capability_pack="public-web-github-read",
        required_pool="ci-ephemeral", job_id="job-1", lease_token="secret",
        lease_generation=7, target_state="building",
    )
    assert expiry == "expiry"
    assert seen["heartbeat"] == ("job-1", "gha-123-1", "secret", 7, 900)
    assert seen["transition"] == ("job-1", "gha-123-1", "secret", 7, "building")
    connection.close()
