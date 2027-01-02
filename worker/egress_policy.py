"""Fail-closed validation primitives for OMEGA worker network policy.

These helpers validate policy and destinations. They do not create a firewall,
open sockets, resolve DNS, or replace an isolated VM's egress controls.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Mapping
from urllib.parse import urlsplit


class EgressPolicyError(ValueError):
    """A worker network policy or destination violates the approved contract."""


_HOST_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_REQUIRED_KEYS = frozenset({
    "default",
    "allowlist",
    "allowed_schemes",
    "max_redirects",
    "dns_policy",
    "reject_non_global_addresses",
    "proxy_mode",
    "egress_firewall_required",
    "max_response_bytes",
})


@dataclass(frozen=True)
class EgressPolicy:
    allowlist: frozenset[tuple[str, int]]
    max_redirects: int
    max_response_bytes: int


def _parse_allowlist_entry(value: Any) -> tuple[str, int]:
    if not isinstance(value, str) or len(value) > 260:
        raise EgressPolicyError("allowlist entries must be host:port text")
    host, separator, port_text = value.rpartition(":")
    if not separator or not _HOST_RE.fullmatch(host):
        raise EgressPolicyError("allowlist entries require an exact DNS hostname")
    if not port_text.isascii() or not port_text.isdigit():
        raise EgressPolicyError("allowlist entries require a numeric port")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise EgressPolicyError("allowlist port is out of range")
    return host, port


def validate_worker_egress_policy(value: Mapping[str, Any]) -> EgressPolicy:
    """Validate the complete worker-job egress contract; reject unknown fields."""
    if not isinstance(value, Mapping) or set(value) != _REQUIRED_KEYS:
        raise EgressPolicyError("network policy must contain exactly the required fields")
    if value["default"] != "deny":
        raise EgressPolicyError("worker egress default must be deny")
    schemes = value["allowed_schemes"]
    if schemes != ["https"]:
        raise EgressPolicyError("only HTTPS is allowed")
    redirects = value["max_redirects"]
    if isinstance(redirects, bool) or not isinstance(redirects, int) or not 0 <= redirects <= 3:
        raise EgressPolicyError("max_redirects must be an integer from 0 to 3")
    if value["dns_policy"] != "resolve_validate_pin_per_redirect":
        raise EgressPolicyError("DNS must be resolved, validated and pinned for every redirect")
    if value["reject_non_global_addresses"] is not True:
        raise EgressPolicyError("non-global DNS answers must be rejected")
    if value["proxy_mode"] != "disabled":
        raise EgressPolicyError("ambient and configured proxies must be disabled")
    if value["egress_firewall_required"] is not True:
        raise EgressPolicyError("an independent VM-level egress firewall is mandatory")
    max_response_bytes = value["max_response_bytes"]
    if (
        isinstance(max_response_bytes, bool)
        or not isinstance(max_response_bytes, int)
        or not 1 <= max_response_bytes <= 5_242_880
    ):
        raise EgressPolicyError("max_response_bytes must be an integer from 1 to 5242880")
    entries = value["allowlist"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= 64:
        raise EgressPolicyError("allowlist must contain 1..64 exact host:port entries")
    parsed = [_parse_allowlist_entry(item) for item in entries]
    if len(set(parsed)) != len(parsed):
        raise EgressPolicyError("allowlist entries must be unique")
    return EgressPolicy(allowlist=frozenset(parsed), max_redirects=redirects, max_response_bytes=max_response_bytes)


def validate_destination(url: str, policy: EgressPolicy) -> tuple[str, int]:
    """Validate a URL against the exact host:port allowlist."""
    if not isinstance(url, str) or not url or len(url) > 4096 or "\\" in url:
        raise EgressPolicyError("invalid destination URL")
    try:
        parsed = urlsplit(url)
        parsed_port = parsed.port
        port = 443 if parsed_port is None else parsed_port
    except (TypeError, ValueError):
        raise EgressPolicyError("malformed destination URL") from None
    host = (parsed.hostname or "").lower().rstrip(".")
    if (
        parsed.scheme.lower() != "https"
        or parsed.username is not None
        or parsed.password is not None
        or not host
        or parsed.netloc.endswith(":")
        or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url)
        or (host, port) not in policy.allowlist
    ):
        raise EgressPolicyError("destination is not in the HTTPS host allowlist")
    return host, port


def validate_resolved_addresses(values: list[str] | tuple[str, ...]) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
    """Reject empty, malformed, or mixed DNS answers containing any non-global IP."""
    if not isinstance(values, (list, tuple)) or not values:
        raise EgressPolicyError("DNS must return at least one address")
    parsed = []
    for value in values:
        try:
            address = ipaddress.ip_address(value)
        except (TypeError, ValueError):
            raise EgressPolicyError("DNS returned an invalid IP address") from None
        if not address.is_global or address.is_reserved:
            raise EgressPolicyError("DNS returned a non-global or reserved IP address")
        if address not in parsed:
            parsed.append(address)
    return tuple(parsed)


def validate_redirect_count(count: int, policy: EgressPolicy) -> None:
    if isinstance(count, bool) or not isinstance(count, int) or count < 0 or count > policy.max_redirects:
        raise EgressPolicyError("redirect limit exceeded")
