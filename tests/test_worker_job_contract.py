from __future__ import annotations

import pytest

from worker.job_contract import (
    WorkerJobContractError,
    validate_worker_job_security_contract,
)


def valid_job():
    return {
        "job_id": "job-123",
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
    result = validate_worker_job_security_contract(valid_job())
    assert result.job_id == "job-123"
    assert result.vault_repository == "ukaeke-stack/omega-vault-agent-reach"
    assert result.egress.allowlist == frozenset({
        ("api.github.com", 443),
        ("mcp.exa.ai", 443),
    })


@pytest.mark.parametrize(
    "mutate",
    [
        lambda job: job.update({"job_id": ""}),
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
        validate_worker_job_security_contract(job)


def test_worker_job_security_contract_rejects_missing_policy_and_wrong_types():
    with pytest.raises(WorkerJobContractError):
        validate_worker_job_security_contract(None)
    job = valid_job()
    del job["network_policy"]
    with pytest.raises(WorkerJobContractError):
        validate_worker_job_security_contract(job)
