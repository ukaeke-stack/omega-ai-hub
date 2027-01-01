from __future__ import annotations

import base64
import json
import re
import tomllib
from typing import Any
from urllib.parse import quote

from fastapi import HTTPException

from app import discovery

MAX_MANIFESTS = 6
MAX_MANIFEST_BYTES = 64 * 1024
SUPPORTED_MANIFESTS = {
    "requirements.txt", "pyproject.toml", "Pipfile",
    "package.json", "go.mod", "Cargo.toml", "pom.xml",
    "build.gradle", "build.gradle.kts",
}


def _dependencies_from_manifest(filename: str, content: str) -> list[dict[str, str]]:
    dependencies: list[dict[str, str]] = []
    if filename == "requirements.txt":
        for line in content.splitlines():
            value = line.strip()
            if not value or value.startswith(("#", "-", "git+", "http://", "https://")):
                continue
            match = re.match(r"^([A-Za-z0-9_.-]+)\s*(.*)$", value)
            if match:
                dependencies.append({"name": match.group(1), "constraint": match.group(2).strip()})
    elif filename == "package.json":
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return dependencies
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            values = data.get(section, {})
            if isinstance(values, dict):
                dependencies.extend(
                    {"name": str(name), "constraint": str(version), "group": section}
                    for name, version in values.items()
                )
    elif filename == "pyproject.toml":
        try:
            data = tomllib.loads(content)
        except tomllib.TOMLDecodeError:
            return dependencies
        project = data.get("project", {})
        if isinstance(project, dict) and isinstance(project.get("dependencies"), list):
            for item in project["dependencies"]:
                match = re.match(r"^([A-Za-z0-9_.-]+)\s*(.*)$", str(item))
                if match:
                    dependencies.append({"name": match.group(1), "constraint": match.group(2).strip()})
        poetry = data.get("tool", {}).get("poetry", {})
        if isinstance(poetry, dict) and isinstance(poetry.get("dependencies"), dict):
            dependencies.extend(
                {"name": str(name), "constraint": str(version), "group": "poetry"}
                for name, version in poetry["dependencies"].items() if name != "python"
            )
    elif filename == "Cargo.toml":
        try:
            data = tomllib.loads(content)
        except tomllib.TOMLDecodeError:
            return dependencies
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            values = data.get(section, {})
            if isinstance(values, dict):
                dependencies.extend(
                    {"name": str(name), "constraint": str(value), "group": section}
                    for name, value in values.items()
                )
    elif filename == "go.mod":
        for line in content.splitlines():
            match = re.match(r"^\s*([A-Za-z0-9._~/-]+)\s+(v\S+)", line)
            if match and match.group(1) != "module":
                dependencies.append({"name": match.group(1), "constraint": match.group(2)})
    return dependencies


def analyze_github_repository(url: str, revision: str | None = None) -> dict[str, Any]:
    """Read bounded root manifests at the default branch or an explicitly pinned commit; never execute code."""
    owner, repository = discovery.parse_github_repo_url(url)
    owner_path, repo_path = quote(owner, safe=""), quote(repository, safe="")
    base = f"/repos/{owner_path}/{repo_path}"
    metadata = discovery._request(base)
    branch = metadata.get("default_branch")
    if not isinstance(branch, str) or not branch:
        raise HTTPException(status_code=502, detail="GitHub repository has no resolvable default branch")

    commit_ref = revision or branch
    commit = discovery._request(f"{base}/commits/{quote(commit_ref, safe='')}")
    resolved_revision = commit.get("sha")
    if not isinstance(resolved_revision, str) or not re.fullmatch(r"[0-9a-fA-F]{40,64}", resolved_revision):
        raise HTTPException(status_code=502, detail="GitHub did not return a valid immutable commit SHA")
    if revision and resolved_revision.lower() != revision.lower():
        raise HTTPException(status_code=422, detail="Requested source revision could not be verified")
    revision = resolved_revision.lower()

    root = discovery._request(f"{base}/contents", {"ref": revision})
    if not isinstance(root, list):
        raise HTTPException(status_code=502, detail="GitHub root directory response was not a file listing")

    candidates = [
        item for item in root
        if isinstance(item, dict)
        and item.get("type") == "file"
        and item.get("name") in SUPPORTED_MANIFESTS
        and isinstance(item.get("size"), int)
        and item["size"] <= MAX_MANIFEST_BYTES
    ][:MAX_MANIFESTS]

    manifest_evidence = []
    dependencies = []
    for item in candidates:
        path = item.get("path")
        if not isinstance(path, str) or "/" in path or path in {".", ".."}:
            continue
        result = discovery._request(f"{base}/contents/{quote(path, safe='')}", {"ref": revision})
        if result.get("encoding") != "base64" or not isinstance(result.get("content"), str):
            manifest_evidence.append({"path": path, "status": "unavailable_or_unsupported_encoding"})
            continue
        try:
            raw = base64.b64decode(result["content"], validate=False)
            if len(raw) > MAX_MANIFEST_BYTES:
                raise ValueError("manifest exceeds inspection limit")
            content = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            manifest_evidence.append({"path": path, "status": "rejected_invalid_or_oversized_content"})
            continue
        parsed = _dependencies_from_manifest(path, content)
        dependencies.extend(parsed)
        manifest_evidence.append({
            "path": path,
            "blob_sha": result.get("sha"),
            "size_bytes": len(raw),
            "status": "read_and_parsed" if path in {"requirements.txt", "pyproject.toml", "package.json", "go.mod", "Cargo.toml"} else "read_not_parsed",
            "dependency_count": len(parsed),
        })

    readme_item = next(
        (
            item for item in root
            if isinstance(item, dict)
            and item.get("type") == "file"
            and str(item.get("name", "")).lower() in {"readme.md", "readme.rst", "readme.txt"}
            and isinstance(item.get("size"), int)
            and item["size"] <= MAX_MANIFEST_BYTES
        ),
        None,
    )
    readme_text = None
    readme_evidence: dict[str, Any] = {"status": "not_found"}
    if readme_item is not None:
        readme_path = readme_item.get("path")
        if isinstance(readme_path, str) and "/" not in readme_path:
            readme_result = discovery._request(
                f"{base}/contents/{quote(readme_path, safe='')}", {"ref": revision}
            )
            if readme_result.get("encoding") == "base64" and isinstance(readme_result.get("content"), str):
                try:
                    readme_raw = base64.b64decode(readme_result["content"], validate=False)
                    if len(readme_raw) <= MAX_MANIFEST_BYTES:
                        readme_text = readme_raw.decode("utf-8")
                        readme_evidence = {
                            "path": readme_path,
                            "blob_sha": readme_result.get("sha"),
                            "size_bytes": len(readme_raw),
                            "status": "read",
                        }
                    else:
                        readme_evidence = {"path": readme_path, "status": "rejected_oversized_content"}
                except (ValueError, UnicodeDecodeError):
                    readme_evidence = {"path": readme_path, "status": "rejected_invalid_content"}
            else:
                readme_evidence = {"path": readme_path, "status": "unavailable_or_unsupported_encoding"}

    normalized = discovery._normalize_repo(metadata)
    return {
        "repository": normalized,
        "source_revision": revision,
        "source_ref": branch,
        "manifest_evidence": manifest_evidence,
        "readme_evidence": readme_evidence,
        "readme_text": readme_text,
        "dependencies": dependencies,
        "dependency_count": len(dependencies),
        "inspection_limits": {
            "maximum_manifest_files": MAX_MANIFESTS,
            "maximum_manifest_bytes_each": MAX_MANIFEST_BYTES,
            "scope": "root-level supported manifests only",
        },
        "not_checked": [
            "transitive dependency resolution",
            "dependency or source-code vulnerabilities",
            "build-script behavior",
            "license compatibility",
            "model weight availability",
            "hardware/runtime compatibility",
            "whether the project can be installed or executed",
        ],
        "recommendation": "candidate_for_manual_review",
    }


def verify_github_commit_revision(url: str, revision: str) -> str:
    """Verify that a full commit SHA belongs to the requested public GitHub repository."""
    owner, repository = discovery.parse_github_repo_url(url)
    base = f"/repos/{quote(owner, safe='')}/{quote(repository, safe='')}"
    result = discovery._request(f"{base}/commits/{quote(revision, safe='')}")
    resolved = result.get("sha") if isinstance(result, dict) else None
    if not isinstance(resolved, str) or resolved.lower() != revision.lower():
        raise HTTPException(status_code=422, detail="Commit SHA could not be verified for this repository")
    return resolved.lower()
