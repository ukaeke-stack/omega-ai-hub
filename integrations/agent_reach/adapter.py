"""Narrow OMEGA entry point for preserved Agent Reach channel implementations."""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ADAPTER_VERSION = "0.1.0"
SOURCE_REPOSITORY = "https://github.com/Panniantong/Agent-Reach"
SOURCE_COMMIT = "6b0b283ef90c6078ba1e49d84bfd8b1b24b05722"
VAULT_REPOSITORY = "ukaeke-stack/omega-vault-agent-reach"
VAULT_COMMIT = "5af4126c3dd563fcb2e6bc13ec763218510569e7"
MAX_QUERY_CHARS = 2_000
MAX_TARGET_CHARS = 2_048
MAX_RESULTS = 10
MAX_TIMEOUT_SECONDS = 30
MAX_RESULT_BYTES = 5 * 1024 * 1024


class AdapterPolicyError(RuntimeError):
    """A request violates the OMEGA adapter's fixed capability policy."""


def _channel(name: str):
    # Requires OMEGA's reviewed lazy-registry overlay on the disposable source copy.
    from agent_reach.channels import get_channel

    channel = get_channel(name)
    if channel is None:
        raise AdapterPolicyError(f"Agent Reach channel is not registered: {name}")
    return channel


def _validate_text(value: Any, field: str, maximum: int) -> str:
    if not isinstance(value, str):
        raise AdapterPolicyError(f"{field} must be text")
    value = value.strip()
    if not value or len(value) > maximum:
        raise AdapterPolicyError(f"{field} must contain 1..{maximum} characters")
    if any(ord(ch) < 0x20 and ch not in "\\t\\n\\r" for ch in value):
        raise AdapterPolicyError(f"{field} contains control characters")
    return value


def _validate_limit(limit: Any) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_RESULTS:
        raise AdapterPolicyError(f"limit must be an integer between 1 and {MAX_RESULTS}")
    return limit


def _validate_timeout(timeout: Any) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise AdapterPolicyError("timeout must be numeric")
    if not 1 <= float(timeout) <= MAX_TIMEOUT_SECONDS:
        raise AdapterPolicyError(f"timeout must be between 1 and {MAX_TIMEOUT_SECONDS} seconds")
    return float(timeout)


def _assert_credential_free_github() -> None:
    if os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"):
        raise AdapterPolicyError("GitHub credentials are forbidden in the public-read worker")
    if (Path.home() / ".agent-reach" / "config.yaml").exists():
        raise AdapterPolicyError("Agent Reach user configuration is forbidden in the public-read worker")


def _result(channel: str, action: str, items: list[dict]) -> dict:
    if not isinstance(items, list) or len(items) > MAX_RESULTS:
        raise AdapterPolicyError(f"channel returned an invalid result list or more than {MAX_RESULTS} items")
    if any(not isinstance(item, dict) for item in items):
        raise AdapterPolicyError("channel returned a non-object result item")
    try:
        encoded = json.dumps(
            items, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise AdapterPolicyError("channel returned a non-JSON result") from None
    if len(encoded) > MAX_RESULT_BYTES:
        raise AdapterPolicyError(f"normalized result exceeds {MAX_RESULT_BYTES} bytes")
    return {
        "schema_version": 1,
        "ok": True,
        "channel": channel,
        "action": action,
        "items": items,
        "provenance": {
            "request_id": str(uuid.uuid4()),
            "source_repository": SOURCE_REPOSITORY,
            "source_commit": SOURCE_COMMIT,
            "vault_repository": VAULT_REPOSITORY,
            "vault_commit": VAULT_COMMIT,
            "channel": channel,
            "operation": f"{channel}.{action}",
            "adapter_version": ADAPTER_VERSION,
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
            "result_sha256": hashlib.sha256(encoded).hexdigest(),
        },
    }


def search_web(query: str, *, limit: int = 5, timeout: float = 20) -> dict:
    query = _validate_text(query, "query", MAX_QUERY_CHARS)
    limit = _validate_limit(limit)
    timeout = _validate_timeout(timeout)
    items = _channel("web")._exa_search(query=query, limit=limit, timeout=timeout)
    return _result("web", "search", items)


def read_web(target: str, *, timeout: float = 20) -> dict:
    target = _validate_text(target, "target", MAX_TARGET_CHARS)
    _validate_timeout(timeout)
    raise AdapterPolicyError(
        "web URL reading is disabled until remote-reader SSRF and redirect behavior is independently validated"
    )


def search_github(query: str, *, limit: int = 5, timeout: float = 20) -> dict:
    query = _validate_text(query, "query", MAX_QUERY_CHARS)
    limit = _validate_limit(limit)
    timeout = _validate_timeout(timeout)
    _assert_credential_free_github()
    items = _channel("github")._api_search(query=query, limit=limit, timeout=timeout)
    return _result("github", "search", items)


def read_github(target: str, *, timeout: float = 20) -> dict:
    target = _validate_text(target, "target", MAX_TARGET_CHARS)
    timeout = _validate_timeout(timeout)
    _assert_credential_free_github()
    github = _channel("github")
    from agent_reach.channels.github import _parse_target

    owner, repo, number = _parse_target(target)
    canonical_target = f"{owner}/{repo}" + (f"/issues/{number}" if number is not None else "")
    items = github._api_read(target=canonical_target, timeout=timeout)
    return _result("github", "read", items)


__all__ = ["AdapterPolicyError", "read_github", "read_web", "search_github", "search_web"]
