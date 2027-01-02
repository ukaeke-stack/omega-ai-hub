"""Verify the independent Agent Reach snapshot manifest after safe extraction.

Checks the manifest's source identity against the signed job and re-hashes every
listed frozen source file. It does not reconstruct Git objects or prove the
claimed upstream Git tree SHA from a tar archive.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


class SnapshotManifestError(ValueError):
    """An extracted independent snapshot does not match its signed provenance."""


_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_GIT_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_REPO_PART = re.compile(r"^[A-Za-z0-9_.-]+$")


@dataclass(frozen=True)
class VerifiedSnapshotManifest:
    source_repository: str
    source_commit: str
    source_tree_sha: str
    license_spdx: str
    source_file_count: int
    source_total_bytes: int
    manifest_sha256: str


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SnapshotManifestError("snapshot manifest contains duplicate JSON keys")
        result[key] = value
    return result


def _canonical_repository(value: str) -> str:
    if not isinstance(value, str) or len(value) > 512:
        raise SnapshotManifestError("snapshot source repository is invalid")
    parsed = urlsplit(value)
    if parsed.scheme != "https" or parsed.hostname != "github.com" or parsed.port is not None:
        raise SnapshotManifestError("snapshot source repository must be an HTTPS GitHub URL")
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise SnapshotManifestError("snapshot source repository URL contains unsupported components")
    path = parsed.path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    parts = path.split("/")
    if len(parts) != 2 or any(not _REPO_PART.fullmatch(part) for part in parts):
        raise SnapshotManifestError("snapshot source repository must identify owner/name")
    return "/".join(part.lower() for part in parts)


def _safe_relative_path(value: Any) -> tuple[str, ...]:
    if not isinstance(value, str) or not value or len(value.encode("utf-8", "strict")) > 4096:
        raise SnapshotManifestError("manifest file path is empty or too long")
    if value.startswith("/") or "\\" in value or "\x00" in value:
        raise SnapshotManifestError("manifest contains an unsafe file path")
    parts = tuple(value.split("/"))
    if any(part in ("", ".", "..") or ":" in part for part in parts):
        raise SnapshotManifestError("manifest contains an unsafe file path component")
    return parts


def _open_root_without_symlinks(path: Path) -> int:
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise SnapshotManifestError("platform lacks required no-follow filesystem primitives")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags) if path.is_absolute() else os.open(".", flags)
    try:
        for component in path.parts:
            if component in ("/", "", "."):
                continue
            if component == "..":
                raise SnapshotManifestError("snapshot root path contains parent traversal")
            next_fd = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except Exception:
        os.close(fd)
        raise


def _open_relative_regular(root_fd: int, parts: tuple[str, ...]) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_NOFOLLOW
    parent_fd = os.dup(root_fd)
    try:
        for component in parts[:-1]:
            next_fd = os.open(component, flags, dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = next_fd
        fd = os.open(parts[-1], file_flags, dir_fd=parent_fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise SnapshotManifestError("manifest path does not resolve to a regular file")
        return fd
    except SnapshotManifestError:
        raise
    except OSError:
        raise SnapshotManifestError("manifest file is missing or traverses a symlink") from None
    finally:
        os.close(parent_fd)


def _read_relative(root_fd: int, parts: tuple[str, ...], limit: int) -> bytes:
    fd = _open_relative_regular(root_fd, parts)
    try:
        size = os.fstat(fd).st_size
        if size < 0 or size > limit:
            raise SnapshotManifestError("snapshot manifest exceeds its size limit")
        chunks = []
        remaining = size
        while remaining:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                raise SnapshotManifestError("snapshot manifest ended unexpectedly")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(fd, 1):
            raise SnapshotManifestError("snapshot manifest changed while being read")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _hash_relative(root_fd: int, parts: tuple[str, ...], expected_size: int) -> tuple[int, str]:
    fd = _open_relative_regular(root_fd, parts)
    digest = hashlib.sha256()
    total = 0
    try:
        declared_size = os.fstat(fd).st_size
        if declared_size != expected_size or declared_size < 0:
            raise SnapshotManifestError(f"snapshot file size mismatch: {'/'.join(parts)}")
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > expected_size:
                raise SnapshotManifestError(f"snapshot file grew during verification: {'/'.join(parts)}")
            digest.update(chunk)
        if total != expected_size:
            raise SnapshotManifestError(f"snapshot file changed during verification: {'/'.join(parts)}")
        return total, digest.hexdigest()
    finally:
        os.close(fd)


def verify_agent_reach_snapshot_manifest(
    snapshot_root: str | os.PathLike[str],
    *,
    expected_source_repository: str,
    expected_source_commit: str,
    max_manifest_bytes: int = 2 * 1024 * 1024,
    max_source_files: int = 20_000,
    max_source_bytes: int = 256 * 1024 * 1024,
) -> VerifiedSnapshotManifest:
    """Verify Agent Reach snapshot identity, MIT licence and every source hash."""
    if not _GIT_SHA.fullmatch(expected_source_commit or ""):
        raise SnapshotManifestError("signed job source commit is invalid")
    for value, maximum, label in (
        (max_manifest_bytes, 2 * 1024 * 1024, "manifest byte"),
        (max_source_files, 20_000, "source file"),
        (max_source_bytes, 256 * 1024 * 1024, "source byte"),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
            raise SnapshotManifestError(f"{label} limit is outside the permitted range")

    try:
        expected_repo = _canonical_repository(expected_source_repository)
        root_fd = _open_root_without_symlinks(Path(snapshot_root))
    except SnapshotManifestError:
        raise
    except OSError:
        raise SnapshotManifestError("snapshot root is not a safe directory") from None

    try:
        raw = _read_relative(root_fd, ("SNAPSHOT-MANIFEST.json",), max_manifest_bytes)
        try:
            manifest = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=_reject_duplicate_pairs)
        except SnapshotManifestError:
            raise
        except (UnicodeError, json.JSONDecodeError):
            raise SnapshotManifestError("snapshot manifest is not valid UTF-8 JSON") from None
        if not isinstance(manifest, dict):
            raise SnapshotManifestError("snapshot manifest must be a JSON object")

        if manifest.get("schema_version") != "1.0" or manifest.get("tool_id") != "agent-reach":
            raise SnapshotManifestError("snapshot manifest identity or schema version is unsupported")
        if _canonical_repository(manifest.get("source_repository")) != expected_repo:
            raise SnapshotManifestError("snapshot manifest source repository does not match signed job")
        if manifest.get("source_commit") != expected_source_commit:
            raise SnapshotManifestError("snapshot manifest source commit does not match signed job")
        tree_sha = manifest.get("source_tree_sha")
        if not isinstance(tree_sha, str) or not _GIT_SHA.fullmatch(tree_sha):
            raise SnapshotManifestError("snapshot manifest source tree SHA is invalid")
        if manifest.get("automatic_upstream_sync") is not False:
            raise SnapshotManifestError("snapshot manifest must disable automatic upstream sync")

        licence = manifest.get("license")
        if not isinstance(licence, dict) or licence.get("declared_spdx") != "MIT":
            raise SnapshotManifestError("Agent Reach snapshot must declare the reviewed MIT licence")
        licence_path = _safe_relative_path(licence.get("file"))
        licence_digest = licence.get("sha256")
        if not isinstance(licence_digest, str) or not _SHA256.fullmatch(licence_digest):
            raise SnapshotManifestError("snapshot licence digest is invalid")

        entries = manifest.get("files")
        declared_count = manifest.get("source_file_count")
        declared_total = manifest.get("source_total_bytes")
        if (
            not isinstance(entries, list)
            or isinstance(declared_count, bool)
            or not isinstance(declared_count, int)
            or declared_count != len(entries)
            or not 1 <= declared_count <= max_source_files
            or isinstance(declared_total, bool)
            or not isinstance(declared_total, int)
            or not 0 <= declared_total <= max_source_bytes
        ):
            raise SnapshotManifestError("snapshot source inventory metadata is invalid")

        seen: set[tuple[str, ...]] = set()
        total = 0
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {"path", "size_bytes", "sha256"}:
                raise SnapshotManifestError("snapshot source inventory entry is malformed")
            parts = _safe_relative_path(entry.get("path"))
            if parts in seen:
                raise SnapshotManifestError("snapshot source inventory contains duplicate paths")
            seen.add(parts)
            size = entry.get("size_bytes")
            digest = entry.get("sha256")
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                raise SnapshotManifestError("snapshot source file size is invalid")
            if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
                raise SnapshotManifestError("snapshot source file SHA-256 is invalid")
            if size > max_source_bytes - total:
                raise SnapshotManifestError("snapshot source inventory exceeds byte limit")
            file_size, actual_digest = _hash_relative(root_fd, parts, size)
            if actual_digest != digest:
                raise SnapshotManifestError(f"snapshot source file hash mismatch: {'/'.join(parts)}")
            total += file_size
            if total > max_source_bytes:
                raise SnapshotManifestError("snapshot source inventory exceeds byte limit")

        if total != declared_total:
            raise SnapshotManifestError("snapshot source total byte count does not match inventory")
        _, actual_licence_digest = _hash_relative(
            root_fd, licence_path, _relative_size(root_fd, licence_path)
        )
        if actual_licence_digest != licence_digest:
            raise SnapshotManifestError("snapshot MIT licence file hash mismatch")

        return VerifiedSnapshotManifest(
            source_repository=expected_repo,
            source_commit=expected_source_commit,
            source_tree_sha=tree_sha,
            license_spdx="MIT",
            source_file_count=declared_count,
            source_total_bytes=total,
            manifest_sha256=hashlib.sha256(raw).hexdigest(),
        )
    finally:
        os.close(root_fd)


def _relative_size(root_fd: int, parts: tuple[str, ...]) -> int:
    fd = _open_relative_regular(root_fd, parts)
    try:
        return os.fstat(fd).st_size
    finally:
        os.close(fd)
