from __future__ import annotations

import os
import re
from urllib.parse import quote, urlparse

import httpx
from fastapi import HTTPException

GITHUB_API = "https://api.github.com"
MANIFEST_FILES = {
    "pyproject.toml": "python",
    "requirements.txt": "python",
    "package.json": "node",
    "pnpm-lock.yaml": "node",
    "yarn.lock": "node",
    "package-lock.json": "node",
    "Dockerfile": "container",
    "docker-compose.yml": "container",
    "compose.yaml": "container",
    "go.mod": "go",
    "Cargo.toml": "rust",
    "pom.xml": "java",
    "build.gradle": "java",
}


def _headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "omega-ai-hub-repository-discovery",
    }
    token = os.getenv("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _request(path: str, params: dict | None = None):
    try:
        response = httpx.get(
            f"{GITHUB_API}{path}",
            headers=_headers(),
            params=params,
            timeout=httpx.Timeout(12.0, connect=5.0),
            follow_redirects=False,
        )
    except httpx.TimeoutException as exc:
        raise HTTPException(status_code=504, detail="GitHub request timed out") from exc
    except httpx.RequestError as exc:
        raise HTTPException(status_code=502, detail="GitHub could not be reached") from exc

    if response.status_code == 404:
        raise HTTPException(status_code=404, detail="GitHub repository or resource not found")
    if response.status_code == 403 and response.headers.get("X-RateLimit-Remaining") == "0":
        raise HTTPException(status_code=429, detail="GitHub API rate limit reached; configure GITHUB_TOKEN")
    if response.status_code == 401:
        raise HTTPException(status_code=502, detail="GitHub rejected the configured API credential")
    if response.status_code >= 400:
        raise HTTPException(status_code=502, detail=f"GitHub API returned HTTP {response.status_code}")
    return response.json()


def _normalize_repo(item: dict) -> dict:
    license_info = item.get("license") or {}
    return {
        "full_name": item.get("full_name"),
        "name": item.get("name"),
        "owner": (item.get("owner") or {}).get("login"),
        "html_url": item.get("html_url"),
        "description": item.get("description"),
        "language": item.get("language"),
        "license_spdx_id": license_info.get("spdx_id"),
        "default_branch": item.get("default_branch"),
        "stars": item.get("stargazers_count", 0),
        "forks": item.get("forks_count", 0),
        "open_issues": item.get("open_issues_count", 0),
        "archived": item.get("archived", False),
        "disabled": item.get("disabled", False),
        "created_at": item.get("created_at"),
        "updated_at": item.get("updated_at"),
        "pushed_at": item.get("pushed_at"),
        "topics": item.get("topics", []),
        "source_revision": item.get("default_branch"),
    }


def search_github_repositories(query: str, limit: int = 10) -> dict:
    data = _request("/search/repositories", {"q": query, "sort": "stars", "order": "desc", "per_page": limit})
    return {
        "total_count": data.get("total_count", 0),
        "incomplete_results": data.get("incomplete_results", False),
        "items": [_normalize_repo(item) for item in data.get("items", [])],
        "source": "GitHub Search API",
        "warning": "Search metadata is discovery evidence only; it is not a security or installation approval.",
    }


def parse_github_repo_url(url: str) -> tuple[str, str]:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in {"github.com", "www.github.com"}:
        raise HTTPException(status_code=400, detail="Only canonical https://github.com/OWNER/REPO URLs are supported")
    parts = [part for part in parsed.path.strip("/").split("/") if part]
    if len(parts) != 2 or any(part in {".", ".."} for part in parts):
        raise HTTPException(status_code=400, detail="Expected a GitHub repository URL in OWNER/REPO form")
    owner, repository = parts
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", owner):
        raise HTTPException(status_code=400, detail="Invalid GitHub owner name")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", repository):
        raise HTTPException(status_code=400, detail="Invalid GitHub repository name")
    return owner, repository.removesuffix(".git")


def inspect_github_repository(url: str) -> dict:
    owner, repository = parse_github_repo_url(url)
    encoded_owner, encoded_repository = quote(owner, safe=""), quote(repository, safe="")
    item = _request(f"/repos/{encoded_owner}/{encoded_repository}")
    contents = _request(f"/repos/{encoded_owner}/{encoded_repository}/contents")
    root_files = [entry.get("name") for entry in contents if entry.get("type") == "file"]
    detected = sorted({runtime for filename, runtime in MANIFEST_FILES.items() if filename in root_files})
    metadata = _normalize_repo(item)
    metadata.update({
        "root_files": root_files[:100],
        "detected_runtime_hints": detected,
        "has_license_file_or_metadata": bool(metadata.get("license_spdx_id")),
        "inspection_scope": "GitHub repository metadata and root directory listing only",
        "not_checked": [
            "source-code vulnerabilities",
            "dependency vulnerabilities",
            "build-script behavior",
            "license compatibility",
            "model weight availability",
            "hardware/runtime compatibility",
        ],
        "recommendation": "candidate_for_manual_review",
    })
    return metadata
