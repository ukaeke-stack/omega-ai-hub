import pytest

from app.worker_protocol import (
    InvalidWorkerTransition,
    issue_lease_credential,
    lease_generation_matches,
    lease_token_matches,
    validate_worker_transition,
)


@pytest.mark.parametrize(
    ("current", "target"),
    [
        ("queued", "claimed"),
        ("claimed", "building"),
        ("building", "scanning"),
        ("scanning", "testing"),
        ("testing", "succeeded"),
        ("claimed", "queued"),
        ("queued", "cancelled"),
        ("building", "failed"),
    ],
)
def test_allowed_worker_transitions(current, target):
    validate_worker_transition(current, target)


@pytest.mark.parametrize(
    ("current", "target"),
    [
        ("queued", "building"),
        ("claimed", "succeeded"),
        ("building", "testing"),
        ("succeeded", "queued"),
        ("failed", "claimed"),
        ("cancelled", "building"),
        ("unknown", "queued"),
    ],
)
def test_rejects_invalid_or_terminal_worker_transitions(current, target):
    with pytest.raises(InvalidWorkerTransition):
        validate_worker_transition(current, target)


def test_lease_token_is_random_and_only_hash_is_persistable():
    credential = issue_lease_credential()
    assert len(credential.token) >= 40
    assert len(credential.token_sha256) == 64
    assert credential.token not in credential.token_sha256
    assert lease_token_matches(credential.token, credential.token_sha256)
    assert not lease_token_matches("wrong-token", credential.token_sha256)
    assert not lease_token_matches(credential.token, "invalid")


def test_lease_generation_fences_stale_workers():
    assert lease_generation_matches(3, 3)
    assert not lease_generation_matches(2, 3)
    assert not lease_generation_matches(0, 3)
    assert not lease_generation_matches(True, 1)


def test_worker_job_schema_requires_strict_egress_controls():
    import json
    from pathlib import Path

    schema_path = Path(__file__).parents[1] / "worker" / "worker-job-v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    network = schema["properties"]["network_policy"]
    required = set(network["required"])
    assert {
        "default", "allowlist", "allowed_schemes", "max_redirects",
        "dns_policy", "reject_non_global_addresses", "proxy_mode",
        "egress_firewall_required", "max_response_bytes",
    } <= required
    properties = network["properties"]
    assert properties["default"]["const"] == "deny"
    assert properties["allowed_schemes"]["const"] == ["https"]
    assert properties["max_redirects"]["maximum"] <= 3
    assert properties["dns_policy"]["const"] == "resolve_validate_pin_per_redirect"
    assert properties["reject_non_global_addresses"]["const"] is True
    assert properties["proxy_mode"]["const"] == "disabled"
    assert properties["egress_firewall_required"]["const"] is True
    assert properties["max_response_bytes"]["maximum"] == 5_242_880
    assert properties["allowlist"]["minItems"] >= 1
    assert properties["allowlist"]["items"]["pattern"] == "^[A-Za-z0-9.-]+:[0-9]{1,5}$"
