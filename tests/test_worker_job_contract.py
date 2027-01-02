from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from worker.job_contract import (
    WorkerJobContractError,
    validate_worker_job_security_contract,
)


NOW = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)


def valid_job():
    return {
        "job_id": "8c9e6f3a-4a12-4d80-9f0e-6d7e5f4a3210",
        "issued_at": "2027-01-02T11:59:00Z",
        "expires_at": "2027-01-02T12:10:00Z",
        "source": {"commit_sha": "a" * 40},
        "vault_snapshot": {
            "repository": "ukaeke-stack/omega-vault-agent-reach",
            "commit_sha": "b" * 40,
            "archive_sha256": "c" * 64,
            "upstream_sync": False,
        },
        "build": {"source_read_only": True},
        "policy": {
            "credential_free_test": True,
            "no_host_mounts": True,
            "no_docker_socket": True,
            "non_root": True,
            "no_cloud_metadata": True,
        },
        "network_policy": {
            "default": "deny",
            "allowlist": ["api.github.com:443", "mcp.exa.ai:443"],
            "allowed_schemes": ["https"],
            "max_redirects": 3,
            "dns_policy": "resolve_validate_pin_per_redirect",
            "reject_non_global_addresses": True,
            "proxy_mode": "disabled",
            "egress_firewall_required": True,
            "max_response_bytes": 5_242_880,
        },
    }


def test_worker_job_security_contract_accepts_strict_read_only_envelope():
    result = validate_worker_job_security_contract(valid_job(), now=NOW)
    assert result.job_id == valid_job()["job_id"]
    assert result.vault_repository == "ukaeke-stack/omega-vault-agent-reach"
    assert result.expires_at == datetime(2027, 1, 2, 12, 10, tzinfo=timezone.utc)
    assert result.egress.allowlist == frozenset({
        ("api.github.com", 443),
        ("mcp.exa.ai", 443),
    })


@pytest.mark.parametrize(
    "mutate",
    [
        lambda job: job.update({"job_id": "job-123"}),
        lambda job: job.update({"issued_at": "2027-01-02T11:59:00"}),
        lambda job: job.update({"expires_at": "2027-01-02T11:59:00Z"}),
        lambda job: job["source"].update({"commit_sha": "not-a-commit"}),
        lambda job: job["vault_snapshot"].update({"repository": "../outside"}),
        lambda job: job["vault_snapshot"].update({"commit_sha": "B" * 40}),
        lambda job: job["vault_snapshot"].update({"archive_sha256": "not-a-digest"}),
        lambda job: job["vault_snapshot"].update({"upstream_sync": True}),
        lambda job: job["build"].update({"source_read_only": False}),
        lambda job: job["policy"].update({"no_host_mounts": False}),
        lambda job: job["policy"].update({"no_cloud_metadata": False}),
        lambda job: job["policy"].update({"extra_permission": True}),
        lambda job: job["network_policy"].update({"default": "allow"}),
    ],
)
def test_worker_job_security_contract_rejects_weakened_envelopes(mutate):
    job = valid_job()
    mutate(job)
    with pytest.raises(WorkerJobContractError):
        validate_worker_job_security_contract(job, now=NOW)


def test_worker_job_security_contract_rejects_expired_or_overlong_jobs():
    expired = valid_job()
    expired["expires_at"] = "2027-01-02T11:59:59Z"
    with pytest.raises(WorkerJobContractError, match="expired"):
        validate_worker_job_security_contract(expired, now=NOW)

    overlong = valid_job()
    overlong["expires_at"] = "2027-01-03T12:00:01Z"
    with pytest.raises(WorkerJobContractError, match="24 hours"):
        validate_worker_job_security_contract(overlong, now=NOW)


def test_worker_job_security_contract_rejects_future_issued_jobs():
    job = valid_job()
    job["issued_at"] = (NOW + timedelta(minutes=2)).isoformat()
    job["expires_at"] = (NOW + timedelta(minutes=10)).isoformat()
    with pytest.raises(WorkerJobContractError, match="future"):
        validate_worker_job_security_contract(job, now=NOW)


def test_worker_job_security_contract_rejects_naive_validation_clock():
    with pytest.raises(WorkerJobContractError, match="timezone-aware"):
        validate_worker_job_security_contract(valid_job(), now=datetime(2027, 1, 2, 12, 0))
