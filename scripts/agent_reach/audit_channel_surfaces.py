#!/usr/bin/env python3
"""Static security-surface inventory for preserved Agent Reach channels.

This is source analysis only: it never imports or executes channel code, installs
packages, resolves DNS, or contacts providers. Findings are indicators for
per-pack review, not a dependency lock or security certification.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
from pathlib import Path

CHANNEL_ROOT = Path("agent_reach/channels")
URL_RE = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d+)?")
SENSITIVE_WORDS = (
    "cookie", "token", "password", "credential", "session", "login",
    "authorization", "api_key", "secret", "cdp",
)
EXEC_NAMES = {
    "run_cmd", "subprocess.run", "subprocess.Popen", "Popen", "opencli_call",
    "resolve", "shutil.which", "os.system", "exec", "eval",
}
NETWORK_CALLS = {
    "http_request", "urlopen", "urllib.request.urlopen", "requests.get",
    "requests.post", "requests.request", "httpx.get", "httpx.post",
    "httpx.request", "socket.create_connection", "socket.getaddrinfo",
    "http.client.HTTPSConnection", "http.client.HTTPConnection",
    "opener.open", "_opener.open", "cdp.cookies", "cdp.get_cookies",
}
NETWORK_IMPORT_ROOTS = {"requests", "httpx", "http.client", "socket", "aiohttp", "websocket"}
BROWSER_WORDS = ("browser", "cdp", "opencli", "chrome", "playwright", "selenium")
FILE_ACCESS_CALLS = {"open", "Path.open", "Path.read_text", "Path.read_bytes", "Path.write_text"}


def dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def inspect_channel(path: Path, pack_id: str) -> dict:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    imports: set[str] = set()
    calls: set[str] = set()
    network_calls: set[str] = set()
    file_access_calls: set[str] = set()
    identifiers: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.add(node.module or "")
        elif isinstance(node, ast.Call):
            name = dotted_name(node.func)
            if name in EXEC_NAMES or name.rsplit(".", 1)[-1] in {"run_cmd", "opencli_call"}:
                calls.add(name)
            if name in NETWORK_CALLS or name.rsplit(".", 1)[-1] in {"urlopen", "create_connection"}:
                network_calls.add(name)
            if name in FILE_ACCESS_CALLS or name.rsplit(".", 1)[-1] in {"read_text", "read_bytes", "write_text", "open"}:
                file_access_calls.add(name)
        elif isinstance(node, ast.Name):
            if any(word in node.id.lower() for word in SENSITIVE_WORDS):
                identifiers.add(node.id)
        elif isinstance(node, ast.Attribute):
            if any(word in node.attr.lower() for word in SENSITIVE_WORDS):
                identifiers.add(node.attr)

    hosts = sorted({match.group(0).split("://", 1)[1].split("/")[0] for match in URL_RE.finditer(source)})
    lower = source.lower()
    browser_signals = sorted(word for word in BROWSER_WORDS if word in lower)
    network_imports = sorted(
        item for item in imports
        if item in NETWORK_IMPORT_ROOTS or any(item.startswith(root + ".") for root in NETWORK_IMPORT_ROOTS)
    )
    return {
        "pack": pack_id,
        "source_file": path.as_posix(),
        "imports": sorted(x for x in imports if x),
        "literal_url_hosts": hosts,
        "network_imports": network_imports,
        "network_calls": sorted(network_calls),
        "execution_or_tool_calls": sorted(calls),
        "file_access_calls": sorted(file_access_calls),
        "credential_or_session_identifiers": sorted(identifiers),
        "browser_or_session_signals": browser_signals,
        "static_review_flags": {
            "network_access_surface": bool(network_calls or network_imports or hosts),
            "subprocess_or_external_tool_surface": bool(calls),
            "file_access_surface": bool(file_access_calls),
            "credential_or_session_surface": bool(identifiers),
            "browser_or_session_surface": bool(browser_signals),
        },
        "limitations": [
            "AST and literal-text inventory only; dynamic behavior may not be visible.",
            "Literal URL hosts are not a complete network allowlist.",
            "Imports are not a resolved dependency graph.",
            "Indirect calls, aliases, reflection and dynamically loaded code may be missed.",
        ],
    }


def build_report(source: Path, pack_data: dict) -> dict:
    assigned: dict[str, str] = {}
    for pack in pack_data["packs"]:
        for channel in pack["channels"]:
            if channel in assigned:
                raise ValueError(f"duplicate channel assignment: {channel}")
            assigned[channel] = pack["id"]
    root = source / CHANNEL_ROOT
    actual = {p.stem for p in root.glob("*.py") if p.stem not in {"__init__", "base", "_opencli_site"}}
    if actual != set(assigned):
        raise ValueError(f"pack/source mismatch: missing={sorted(set(assigned)-actual)}, unassigned={sorted(actual-set(assigned))}")
    channels = {
        name: inspect_channel(root / f"{name}.py", pack_id)
        for name, pack_id in sorted(assigned.items())
    }
    return {
        "schema_version": 2,
        "analysis_mode": "static_ast_and_literal_text_only",
        "source_vault_commit": pack_data["source"]["commit"],
        "channel_count": len(channels),
        "pack_count": len(pack_data["packs"]),
        "channels": channels,
        "pack_disposition": {
            pack["id"]: {
                "declared_state": pack["state"],
                "channels": pack["channels"],
                "review_required_before_install": True,
            }
            for pack in pack_data["packs"]
        },
        "policy": {
            "no_install_or_execution": True,
            "no_provider_calls": True,
            "no_credentials_loaded": True,
            "no_pack_activated": True,
        },
        "warning": "Static review aid only. It does not approve installation or activation.",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--packs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    pack_data = json.loads(args.packs.read_text(encoding="utf-8"))
    report = build_report(args.source, pack_data)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Static security-surface inventory passed: {report['channel_count']} channels / {report['pack_count']} packs.")


if __name__ == "__main__":
    main()
