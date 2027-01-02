from __future__ import annotations

import ipaddress
import pytest

from worker.egress_policy import (
    EgressPolicyError,
    validate_destination,
    validate_redirect_count,
    validate_resolved_addresses,
    validate_worker_egress_policy,
)


def policy(**updates):
    value = {
        "default": "deny",
        "allowlist": ["api.github.com:443", "mcp.exa.ai:443"],
        "allowed_schemes": ["https"],
        "max_redirects": 3,
        "dns_policy": "resolve_validate_pin_per_redirect",
        "reject_non_global_addresses": True,
        "proxy_mode": "disabled",
        "egress_firewall_required": True,
        "max_response_bytes": 5_242_880,
    }
    value.update(updates)
    return value


def test_valid_worker_egress_policy_is_normalized():
    parsed = validate_worker_egress_policy(policy())
    assert parsed.allowlist == frozenset({("api.github.com", 443), ("mcp.exa.ai", 443)})
    assert parsed.max_redirects == 3
    assert parsed.max_response_bytes == 5_242_880


@pytest.mark.parametrize(
    "updates",
    [
        {"default": "allow"},
        {"allowed_schemes": ["http", "https"]},
        {"max_redirects": 4},
        {"max_redirects": True},
        {"dns_policy": "resolve_then_connect_by_hostname"},
        {"reject_non_global_addresses": False},
        {"proxy_mode": "environment"},
        {"egress_firewall_required": False},
        {"max_response_bytes": 0},
        {"max_response_bytes": 5_242_881},
        {"max_response_bytes": True},
        {"extra": "not-allowed"},
        {"allowlist": ["*.github.com:443"]},
        {"allowlist": ["api.github.com:*"]},
    ],
)
def test_invalid_worker_egress_policy_is_rejected(updates):
    with pytest.raises(EgressPolicyError):
        validate_worker_egress_policy(policy(**updates))


def test_destination_requires_exact_https_host_and_port():
    parsed = validate_worker_egress_policy(policy())
    assert validate_destination("https://api.github.com/repos/org/repo", parsed) == ("api.github.com", 443)
    with pytest.raises(EgressPolicyError):
        validate_destination("https://github.com/repos/org/repo", parsed)
    with pytest.raises(EgressPolicyError):
        validate_destination("http://api.github.com/", parsed)
    with pytest.raises(EgressPolicyError):
        validate_destination("https://api.github.com:8443/", parsed)
    with pytest.raises(EgressPolicyError):
        validate_destination("https://api.github.com:0/", parsed)
    with pytest.raises(EgressPolicyError):
        validate_destination("https://api.github.com:/", parsed)
    with pytest.raises(EgressPolicyError):
        validate_destination("https://api.github.com" + chr(10) + "/", parsed)
    with pytest.raises(EgressPolicyError):
        validate_destination("https://api.github.com@attacker.example/", parsed)


def test_dns_rejects_empty_malformed_and_any_non_global_answer():
    with pytest.raises(EgressPolicyError):
        validate_resolved_addresses([])
    with pytest.raises(EgressPolicyError):
        validate_resolved_addresses(["not-an-ip"])
    with pytest.raises(EgressPolicyError):
        validate_resolved_addresses(["93.184.216.34", "10.0.0.4"])
    with pytest.raises(EgressPolicyError):
        validate_resolved_addresses(["64:ff9b::a00:1"])
    addresses = validate_resolved_addresses(["93.184.216.34", "93.184.216.34"])
    assert addresses == (ipaddress.ip_address("93.184.216.34"),)


def test_redirect_counter_is_bounded():
    parsed = validate_worker_egress_policy(policy(max_redirects=2))
    validate_redirect_count(2, parsed)
    with pytest.raises(EgressPolicyError):
        validate_redirect_count(3, parsed)
