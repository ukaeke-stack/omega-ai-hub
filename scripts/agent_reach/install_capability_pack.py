#!/usr/bin/env python3
"""Stage a minimal, isolated, source-only Agent Reach capability pack.

This is an ephemeral CI installation, not production deployment. It copies only
the reviewed public web/GitHub channel closure and a restricted registry. It
never installs third-party packages, runs setup hooks, or activates providers.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path

PACK_ID = "public-web-github-read"
ALLOWED_CHANNELS = ("web", "github")
FILES = (
    "agent_reach/__init__.py",
    "agent_reach/channels/base.py",
    "agent_reach/channels/web.py",
    "agent_reach/channels/github.py",
    "agent_reach/runtime/__init__.py",
    "agent_reach/runtime/result.py",
    "agent_reach/runtime/run.py",
    "agent_reach/utils/process.py",
    "agent_reach/utils/text.py",
    "agent_reach/utils/url.py",
)
REGISTRY = '''"""OMEGA allowlisted lazy registry for the public web/GitHub pack."""
from importlib import import_module
from .base import Channel

_ALLOWED = {
    "web": ("web", "WebChannel"),
    "github": ("github", "GitHubChannel"),
}
_CACHE = {}


def get_channel(name: str):
    entry = _ALLOWED.get(name)
    if entry is None:
        return None
    if name not in _CACHE:
        module, cls = entry
        _CACHE[name] = getattr(import_module(f".{module}", __name__), cls)()
    return _CACHE[name]


def get_all_channels():
    return [get_channel(name) for name in _ALLOWED]


ALL_CHANNELS = tuple(_ALLOWED)
__all__ = ["Channel", "ALL_CHANNELS", "get_channel", "get_all_channels"]
'''


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--pack", required=True)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--adapter", type=Path, required=True)
    parser.add_argument(
        "--installation-type",
        choices=("ephemeral_ci_source_stage", "persistent_source_stage"),
        default="ephemeral_ci_source_stage",
    )
    args = parser.parse_args()
    if args.pack != PACK_ID:
        raise SystemExit(f"no approved ephemeral installer exists for pack: {args.pack}")

    source = args.source.resolve()
    manifest = json.loads((source / "SNAPSHOT-MANIFEST.json").read_text(encoding="utf-8"))
    if manifest.get("source_commit") != "6b0b283ef90c6078ba1e49d84bfd8b1b24b05722":
        raise SystemExit("unexpected upstream source commit")
    if manifest.get("automatic_upstream_sync") is not False:
        raise SystemExit("automatic upstream sync must remain disabled")

    github = (source / "agent_reach/channels/github.py").read_text(encoding="utf-8")
    run = (source / "agent_reach/runtime/run.py").read_text(encoding="utf-8")
    if "_OMEGA_ALLOWED_HOSTS" not in run or "ProxyHandler({})" not in run:
        raise SystemExit("fixed-host, proxy-bypass transport overlay is missing")
    api_method = github.split("def _api_get(", 1)[1].split("\n\ndef ", 1)[0]
    if "Config(" in api_method or "GH_TOKEN" in api_method or "GITHUB_TOKEN" in api_method:
        raise SystemExit("GitHub public-read channel still contains credential fallback")

    destination = args.destination.resolve()
    if destination.exists() and any(destination.iterdir()):
        raise SystemExit("destination must be empty")
    destination.mkdir(parents=True, exist_ok=True)
    copied = []
    for relative in FILES:
        src = source / relative
        if not src.is_file() or src.is_symlink():
            raise SystemExit(f"required source file missing or unsafe: {relative}")
        data = src.read_bytes()
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        copied.append({"path": relative, "size_bytes": len(data), "sha256": digest(data)})

    registry_path = destination / "agent_reach/channels/__init__.py"
    registry_path.parent.mkdir(parents=True, exist_ok=True)
    registry_path.write_text(REGISTRY, encoding="utf-8")
    copied.append({
        "path": "agent_reach/channels/__init__.py",
        "size_bytes": len(REGISTRY.encode()),
        "sha256": digest(REGISTRY.encode()),
        "omega_generated_allowlist": True,
    })

    adapter_target = destination / "omega/adapter.py"
    adapter_target.parent.mkdir(parents=True, exist_ok=True)
    adapter_data = args.adapter.read_bytes()
    adapter_target.write_bytes(adapter_data)
    copied.append({"path": "omega/adapter.py", "size_bytes": len(adapter_data), "sha256": digest(adapter_data)})

    install_manifest = {
        "schema_version": 1,
        "pack": PACK_ID,
        "installation_type": args.installation_type,
        "upstream_source_commit": manifest["source_commit"],
        "vault_commit": "5af4126c3dd563fcb2e6bc13ec763218510569e7",
        "allowed_channels": list(ALLOWED_CHANNELS),
        "third_party_dependencies_installed": [],
        "setup_scripts_executed": False,
        "provider_calls_made": False,
        "credentials_loaded": False,
        "activation_state": "disabled",
        "files": sorted(copied, key=lambda item: item["path"]),
    }
    (destination / "INSTALL-MANIFEST.json").write_text(
        json.dumps(install_manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(
        f"Ephemeral source installation staged: {PACK_ID}; "
        f"{len(copied)} files; no third-party dependencies; activation disabled."
    )


if __name__ == "__main__":
    main()
