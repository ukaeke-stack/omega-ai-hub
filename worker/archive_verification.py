"""Verify immutable source archive bytes and inspect tar members safely.

This module never extracts files or executes archive content. Extraction must be
performed later by a separate isolated worker after this inspection succeeds.
"""
from __future__ import annotations

import hashlib
import io
import re
import tarfile
import zlib
from dataclasses import dataclass
from typing import Iterable


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_MAX_ARCHIVE_BYTES = 25 * 1024 * 1024
DEFAULT_MAX_MEMBERS = 20_000
DEFAULT_MAX_UNPACKED_BYTES = 256 * 1024 * 1024
_MAX_PATH_BYTES = 4096


class ArchiveVerificationError(ValueError):
    """An immutable source archive fails integrity or structure validation."""


@dataclass(frozen=True)
class VerifiedArchive:
    sha256: str
    compressed_bytes: int
    member_count: int
    regular_file_count: int
    unpacked_bytes: int
    root_directory: str


def _safe_member_name(name: str) -> tuple[str, bool]:
    if not isinstance(name, str) or not name or len(name.encode("utf-8", "strict")) > _MAX_PATH_BYTES:
        raise ArchiveVerificationError("archive member path is empty or too long")
    if "\x00" in name or "\\" in name or name.startswith("/"):
        raise ArchiveVerificationError("archive contains an unsafe path")
    # GitHub source archives have one top-level directory; reject platform
    # alternate separators and traversal rather than normalizing them away.
    parts = name.split("/")
    if parts[-1] == "":
        parts = parts[:-1]
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ArchiveVerificationError("archive contains an unsafe path component")
    if ":" in parts[0]:
        raise ArchiveVerificationError("archive contains a drive-like path")
    return "/".join(parts), name.endswith("/")


def verify_source_archive(
    archive_bytes: bytes,
    expected_sha256: str,
    *,
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
    max_members: int = DEFAULT_MAX_MEMBERS,
    max_unpacked_bytes: int = DEFAULT_MAX_UNPACKED_BYTES,
) -> VerifiedArchive:
    """Verify exact archive digest and reject unsafe or excessive tar members."""
    if not isinstance(archive_bytes, bytes) or not archive_bytes:
        raise ArchiveVerificationError("archive must be non-empty bytes")
    if not isinstance(expected_sha256, str) or not _SHA256_RE.fullmatch(expected_sha256):
        raise ArchiveVerificationError("expected digest must be lowercase SHA-256")
    limits = (
        (max_archive_bytes, DEFAULT_MAX_ARCHIVE_BYTES, "archive byte"),
        (max_members, DEFAULT_MAX_MEMBERS, "member"),
        (max_unpacked_bytes, DEFAULT_MAX_UNPACKED_BYTES, "unpacked byte"),
    )
    for value, ceiling, label in limits:
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= ceiling:
            raise ArchiveVerificationError(f"{label} limit is outside the permitted range")
    if len(archive_bytes) > max_archive_bytes:
        raise ArchiveVerificationError("compressed archive exceeds byte limit")

    actual = hashlib.sha256(archive_bytes).hexdigest()
    if actual != expected_sha256:
        raise ArchiveVerificationError("archive SHA-256 does not match the issued digest")

    seen: set[str] = set()
    roots: set[str] = set()
    regular_files = 0
    unpacked = 0
    count = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as archive:
            for member in archive:
                count += 1
                if count > max_members:
                    raise ArchiveVerificationError("archive contains too many members")
                path, trailing_directory = _safe_member_name(member.name)
                if path in seen:
                    raise ArchiveVerificationError("archive contains duplicate member paths")
                seen.add(path)
                roots.add(path.split("/", 1)[0])
                if member.isdir():
                    if member.size != 0:
                        raise ArchiveVerificationError("directory member has a non-zero size")
                    continue
                if not member.isfile() or member.issym() or member.islnk():
                    raise ArchiveVerificationError("archive contains a link or special file")
                if trailing_directory:
                    raise ArchiveVerificationError("regular file path has a directory suffix")
                if member.size < 0:
                    raise ArchiveVerificationError("archive member has a negative size")
                unpacked += member.size
                regular_files += 1
                if unpacked > max_unpacked_bytes:
                    raise ArchiveVerificationError("archive unpacked size exceeds byte limit")
    except ArchiveVerificationError:
        raise
    except (tarfile.TarError, OSError, EOFError, UnicodeError, zlib.error):
        raise ArchiveVerificationError("archive is not a valid readable gzip tar") from None

    if count == 0 or len(roots) != 1:
        raise ArchiveVerificationError("archive must contain exactly one top-level directory")
    root = next(iter(roots))
    if not regular_files:
        raise ArchiveVerificationError("archive contains no regular source files")
    return VerifiedArchive(
        sha256=actual,
        compressed_bytes=len(archive_bytes),
        member_count=count,
        regular_file_count=regular_files,
        unpacked_bytes=unpacked,
        root_directory=root,
    )
