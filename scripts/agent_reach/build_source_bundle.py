#!/usr/bin/env python3
"""Build a deterministic, source-only OMEGA Agent Reach bundle and SPDX SBOM."""
from __future__ import annotations

import argparse
import hashlib
import json
import stat
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

UPSTREAM_COMMIT = "6b0b283ef90c6078ba1e49d84bfd8b1b24b05722"
VAULT_COMMIT = "5af4126c3dd563fcb2e6bc13ec763218510569e7"
ALLOWED_PATCH_TARGETS = {
    "agent_reach/channels/__init__.py",
    "agent_reach/channels/github.py",
    "agent_reach/runtime/run.py",
}
OVERLAY_PATHS = (
    "patches/0001-lazy-channel-registry.patch",
    "patches/0002-public-github-no-credentials.patch",
    "patches/0003-fixed-host-redirect-guard.patch",
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()


def read_verified_source(source: Path) -> tuple[dict, dict[str, bytes]]:
    manifest_path = source / "SNAPSHOT-MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("source_commit") != UPSTREAM_COMMIT:
        raise SystemExit("unexpected upstream source commit")
    if manifest.get("automatic_upstream_sync") is not False:
        raise SystemExit("vault snapshot must have automatic upstream sync disabled")
    entries = {entry["path"]: entry for entry in manifest["files"]}
    if len(entries) != int(manifest["source_file_count"]):
        raise SystemExit("manifest file count mismatch")
    payloads: dict[str, bytes] = {}
    changed: set[str] = set()
    actual_paths: set[str] = set()
    for path in source.rglob("*"):
        if path.is_symlink():
            raise SystemExit(f"symlink forbidden in source bundle: {path}")
        if not path.is_file() or ".git" in path.parts or path.name == "SNAPSHOT-MANIFEST.json":
            continue
        rel = path.relative_to(source).as_posix()
        posix = PurePosixPath(rel)
        if posix.is_absolute() or ".." in posix.parts or "\\" in rel or rel != posix.as_posix():
            raise SystemExit(f"unsafe source path: {rel}")
        actual_paths.add(rel)
        data = path.read_bytes()
        payloads[rel] = data
        entry = entries.get(rel)
        if entry is None:
            raise SystemExit(f"unmanifested source file: {rel}")
        if len(data) != entry["size_bytes"] or sha256(data) != entry["sha256"]:
            changed.add(rel)
    if actual_paths != set(entries):
        missing = sorted(set(entries) - actual_paths)
        raise SystemExit(f"source inventory mismatch; missing={missing[:5]}")
    if not changed <= ALLOWED_PATCH_TARGETS:
        raise SystemExit(f"unexpected modified source paths: {sorted(changed - ALLOWED_PATCH_TARGETS)}")
    if changed != ALLOWED_PATCH_TARGETS:
        raise SystemExit(f"expected exactly the three OMEGA overlay targets to change; got {sorted(changed)}")
    original_total = sum(entry["size_bytes"] for entry in entries.values())
    if original_total != int(manifest["source_total_bytes"]):
        raise SystemExit("manifest total byte count mismatch")
    payloads["SNAPSHOT-MANIFEST.json"] = manifest_path.read_bytes()
    return manifest, payloads


def add_file_record(files: list[dict], path: str, data: bytes, package_id: str, license_id: str) -> str:
    file_id = "SPDXRef-File-" + hashlib.sha256(path.encode()).hexdigest()[:16]
    files.append({
        "fileName": "./" + path,
        "SPDXID": file_id,
        "checksums": [{"algorithm": "SHA256", "checksumValue": sha256(data)}],
        "licenseConcluded": license_id,
        "licenseInfoInFiles": [license_id],
        "copyrightText": "NOASSERTION",
    })
    return file_id


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-dir", required=True, type=Path)
    parser.add_argument("--integration-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()

    source = args.source_dir.resolve()
    integration = args.integration_dir.resolve()
    out = args.output_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)

    manifest, files = read_verified_source(source)
    integration_files: dict[str, bytes] = {}
    adapter_path = integration / "adapter.py"
    integration_files["omega/adapter.py"] = adapter_path.read_bytes()
    capability_manifest = integration / "capability-manifest.json"
    capability_manifest_data = json.loads(capability_manifest.read_text(encoding="utf-8"))
    integration_files["omega/capability-manifest.json"] = canonical_json(capability_manifest_data)
    capability_packs = integration / "capability-packs.json"
    integration_files["omega/capability-packs.json"] = capability_packs.read_bytes()
    for rel in OVERLAY_PATHS:
        patch = integration / rel
        if not patch.is_file():
            raise SystemExit(f"missing OMEGA overlay: {rel}")
        integration_files["omega/" + rel] = patch.read_bytes()

    integration_tree_digest = sha256(canonical_json([
        {"path": path, "sha256": sha256(data)}
        for path, data in sorted(integration_files.items())
    ]))
    overlay_manifest = {
        "schema_version": 1,
        "project": "OMEGA AI HUB",
        "capability_pack": "agent-reach-public-web-github-read",
        "adapter_version": "0.1.0",
        "upstream_repository": "https://github.com/Panniantong/Agent-Reach",
        "upstream_commit": UPSTREAM_COMMIT,
        "vault_repository": "https://github.com/ukaeke-stack/omega-vault-agent-reach",
        "vault_commit": VAULT_COMMIT,
        "omega_repository": "https://github.com/ukaeke-stack/omega-ai-hub",
        "omega_integration_tree_sha256": integration_tree_digest,
        "activation_state": "disabled",
        "admin_approval_required": True,
        "runtime_installed": False,
        "provider_calls_tested": False,
        "read_only": True,
        "credential_free": True,
        "allowed_https_hosts": ["api.github.com", "mcp.exa.ai"],
        "supported_operations": ["search_web", "search_github", "read_github"],
        "disabled_operations": capability_manifest_data["disabled_operations"],
        "applied_overlays": list(OVERLAY_PATHS),
        "source_file_count": int(manifest["source_file_count"]),
        "source_original_bytes": int(manifest["source_total_bytes"]),
        "source_manifest_sha256": sha256((source / "SNAPSHOT-MANIFEST.json").read_bytes()),
    }
    integration_files["omega/OMEGA-INTEGRATION.json"] = canonical_json(overlay_manifest)

    bundle_files = {**files, **integration_files}
    bundle_index = {
        "schema_version": 1,
        "files": [
            {"path": path, "size_bytes": len(data), "sha256": sha256(data)}
            for path, data in sorted(bundle_files.items())
        ],
    }
    bundle_files["BUNDLE-MANIFEST.json"] = canonical_json(bundle_index)

    archive_path = out / "agent-reach-omega-public-read-source.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in sorted(bundle_files.items()):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.flag_bits |= 0x800
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)

    agent_inventory = canonical_json([
        {"path": path, "sha256": sha256(data)}
        for path, data in sorted(files.items())
    ])
    omega_inventory = canonical_json([
        {"path": path, "sha256": sha256(data)}
        for path, data in sorted(integration_files.items())
    ])
    packages = [
        {
            "name": "Agent Reach",
            "SPDXID": "SPDXRef-Agent-Reach",
            "versionInfo": "1.6.3",
            "downloadLocation": "https://github.com/ukaeke-stack/omega-vault-agent-reach/tree/" + VAULT_COMMIT,
            "filesAnalyzed": True,
            "checksums": [{"algorithm": "SHA256", "checksumValue": sha256(agent_inventory)}],
            "licenseConcluded": "MIT",
            "licenseDeclared": "MIT",
            "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": "APPLICATION",
        },
        {
            "name": "OMEGA Agent Reach public-read adapter and overlays",
            "SPDXID": "SPDXRef-OMEGA-Adapter",
            "versionInfo": "0.1.0",
            "downloadLocation": "https://github.com/ukaeke-stack/omega-ai-hub",
            "filesAnalyzed": True,
            "checksums": [{"algorithm": "SHA256", "checksumValue": sha256(omega_inventory)}],
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": "APPLICATION",
        },
    ]
    sbom_files = []
    relationships = [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Agent-Reach"},
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-OMEGA-Adapter"},
    ]
    for name, data in sorted(bundle_files.items()):
        is_omega = name.startswith("omega/")
        package_id = "SPDXRef-OMEGA-Adapter" if is_omega else "SPDXRef-Agent-Reach"
        license_id = "NOASSERTION" if is_omega or name == "SNAPSHOT-MANIFEST.json" else "MIT"
        file_id = add_file_record(sbom_files, name, data, package_id, license_id)
        relationships.append({
            "spdxElementId": package_id,
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": file_id,
        })
    sbom = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "OMEGA Agent Reach Public Read Source Bundle",
        "documentNamespace": "https://spdx.org/spdxdocs/omega-agent-reach-" + sha256(canonical_json(bundle_index)),
        "creationInfo": {
            "creators": ["Tool: OMEGA source bundle builder"],
            "created": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        },
        "packages": packages,
        "files": sbom_files,
        "relationships": relationships,
    }
    sbom_path = out / "SBOM.spdx.json"
    sbom_path.write_bytes(canonical_json(sbom))
    digest = sha256(archive_path.read_bytes())
    (out / "agent-reach-omega-public-read-source.zip.sha256").write_text(
        f"{digest}  {archive_path.name}\n", encoding="ascii"
    )
    print(json.dumps({
        "archive": str(archive_path),
        "archive_sha256": digest,
        "archive_bytes": archive_path.stat().st_size,
        "sbom": str(sbom_path),
        "bundle_files": len(bundle_files),
        "source_files": len(files) - 1,
        "patched_source_paths": sorted(ALLOWED_PATCH_TARGETS),
        "third_party_runtime_dependencies": [],
    }, sort_keys=True))


if __name__ == "__main__":
    main()
