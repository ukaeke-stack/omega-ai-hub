#!/usr/bin/env python3
"""Inventory preserved Agent Reach channel requirements without executing channel code."""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path

ROOT_CHANNELS = Path("agent_reach/channels")


def literal(node: ast.AST):
    try:
        return ast.literal_eval(node)
    except (ValueError, TypeError):
        return None


def channel_metadata(path: Path) -> dict:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name.endswith("Channel")]
    metadata = {"module": path.stem, "classes": []}
    for cls in classes:
        attrs = {}
        for node in cls.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                value = node.value
                for target in targets:
                    if isinstance(target, ast.Name) and target.id in {
                        "name", "tools", "prereqs", "login_cookie", "session",
                        "session_home", "level", "login_url"
                    }:
                        attrs[target.id] = literal(value)
        metadata["classes"].append({"class": cls.name, **attrs})
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--packs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    channels_root = args.source / ROOT_CHANNELS
    packs = json.loads(args.packs.read_text(encoding="utf-8"))
    assigned = {}
    for pack in packs["packs"]:
        for channel in pack["channels"]:
            if channel in assigned:
                raise SystemExit(f"channel assigned to multiple packs: {channel}")
            assigned[channel] = pack["id"]

    records = {}
    missing = []
    for channel, pack_id in sorted(assigned.items()):
        path = channels_root / f"{channel}.py"
        if not path.is_file():
            missing.append(channel)
            continue
        records[channel] = {"pack": pack_id, **channel_metadata(path)}

    actual = {p.stem for p in channels_root.glob("*.py") if p.stem not in {"__init__", "base", "_opencli_site"}}
    if missing or set(records) != set(assigned):
        raise SystemExit(f"missing channel source files: {missing}")
    if set(assigned) != actual:
        raise SystemExit(f"pack/source channel mismatch; unassigned={sorted(actual-set(assigned))}, absent={sorted(set(assigned)-actual)}")
    if len(records) != 14:
        raise SystemExit(f"expected 14 preserved channels, found {len(records)}")

    report = {
        "schema_version": 1,
        "source_snapshot": "ukaeke-stack/omega-vault-agent-reach@5af4126c3dd563fcb2e6bc13ec763218510569e7",
        "execution": "static_ast_only_no_imports_no_setup",
        "channel_count": len(records),
        "pack_count": len(packs["packs"]),
        "channels": records,
        "installation_policy": {
            "no_upstream_setup": True,
            "no_browser_login_or_cookie_import": True,
            "no_production_secrets": True,
            "per_pack_isolation_required": True,
            "activation_requires_admin_approval": True,
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Static inventory passed: {len(records)} channels across {len(packs['packs'])} packs.")
    for pack in packs["packs"]:
        print(f"- {pack['id']}: {', '.join(pack['channels'])} [{pack['state']}]")
    print(f"Report: {args.output}")


if __name__ == "__main__":
    main()
