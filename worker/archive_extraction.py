"""Extract verified source archives using descriptor-relative no-follow writes.

The caller must supply a newly-created, private, disposable destination directory.
This module does not create a sandbox, enforce quotas, or execute extracted code.
"""
from __future__ import annotations

import os
import tarfile
from pathlib import Path, PurePosixPath

from worker.archive_verification import (
    ArchiveVerificationError,
    VerifiedArchive,
    verify_source_archive,
)


class ArchiveExtractionError(ValueError):
    """A verified archive could not be safely materialized."""


_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_FILE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
_CHUNK_SIZE = 1024 * 1024


def _open_directory(path: Path) -> int:
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise ArchiveExtractionError("platform lacks required no-follow directory primitives")
    # Walk every component from a trusted filesystem anchor. O_NOFOLLOW on
    # only the final path would still follow symlinks in ancestor components.
    fd = os.open("/", _DIR_FLAGS) if path.is_absolute() else os.open(".", _DIR_FLAGS)
    try:
        for component in path.parts:
            if component in ("/", "", "."):
                continue
            if component == "..":
                raise ArchiveExtractionError("destination path must not contain parent traversal")
            next_fd = os.open(component, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except ArchiveExtractionError:
        os.close(fd)
        raise
    except OSError:
        os.close(fd)
        raise ArchiveExtractionError("destination path contains a missing directory or symlink component") from None


def _ensure_directory(parent_fd: int, name: str) -> int:
    try:
        os.mkdir(name, mode=0o700, dir_fd=parent_fd)
    except FileExistsError:
        pass
    except OSError:
        raise ArchiveExtractionError("could not create archive directory") from None
    try:
        return os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    except OSError:
        raise ArchiveExtractionError("archive path collides with a non-directory or symlink") from None

def _create_root_directory(parent_fd: int, name: str) -> int:
    try:
        os.mkdir(name, mode=0o700, dir_fd=parent_fd)
    except FileExistsError:
        raise ArchiveExtractionError("archive root already exists; refusing to overwrite") from None
    except OSError:
        raise ArchiveExtractionError("could not create fresh archive root") from None
    try:
        return os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    except OSError:
        raise ArchiveExtractionError("new archive root could not be opened safely") from None


def _write_member(parent_fd: int, name: str, source, size: int) -> None:
    fd = -1
    try:
        fd = os.open(name, _FILE_FLAGS, 0o600, dir_fd=parent_fd)
        remaining = size
        while remaining:
            chunk = source.read(min(_CHUNK_SIZE, remaining))
            if not chunk:
                raise ArchiveExtractionError("archive member ended before its declared size")
            view = memoryview(chunk)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise ArchiveExtractionError("short write while extracting archive member")
                view = view[written:]
            remaining -= len(chunk)
        if source.read(1):
            raise ArchiveExtractionError("archive member exceeds its declared size")
        os.fsync(fd)
    except FileExistsError:
        raise ArchiveExtractionError("archive extraction would overwrite an existing path") from None
    except OSError:
        raise ArchiveExtractionError("archive member could not be written safely") from None
    finally:
        if fd >= 0:
            os.close(fd)


def extract_verified_source_archive(
    archive_bytes: bytes,
    expected_sha256: str,
    destination: str | os.PathLike[str],
    *,
    verified: VerifiedArchive | None = None,
) -> Path:
    """Verify again, then extract into a fresh child directory without following links.

    Existing files are never overwritten. File modes are forced to 0600 and
    directory modes to 0700; archive ownership, permissions and timestamps are
    ignored. Partial output is left in the disposable workspace on failure.
    """
    try:
        actual = verify_source_archive(archive_bytes, expected_sha256)
    except ArchiveVerificationError as exc:
        raise ArchiveExtractionError(str(exc)) from None
    if verified is not None and verified != actual:
        raise ArchiveExtractionError("supplied verification record does not match archive bytes")

    root_fd = -1
    destination_fd = -1
    try:
        dest = Path(destination)
        destination_fd = _open_directory(dest)
        root_fd = _create_root_directory(destination_fd, actual.root_directory)
        with tarfile.open(fileobj=__import__("io").BytesIO(archive_bytes), mode="r:gz") as archive:
            for member in archive:
                normalized = member.name.rstrip("/")
                parts = PurePosixPath(normalized).parts
                if not parts or parts[0] != actual.root_directory:
                    raise ArchiveExtractionError("archive root changed after verification")
                relative = parts[1:]
                if not relative:
                    if not member.isdir():
                        raise ArchiveExtractionError("archive root must be a directory")
                    continue
                current_fd = os.dup(root_fd)
                try:
                    for component in relative[:-1]:
                        next_fd = _ensure_directory(current_fd, component)
                        os.close(current_fd)
                        current_fd = next_fd
                    leaf = relative[-1]
                    if member.isdir():
                        next_fd = _ensure_directory(current_fd, leaf)
                        os.close(next_fd)
                    elif member.isfile():
                        source = archive.extractfile(member)
                        if source is None:
                            raise ArchiveExtractionError("could not read verified archive member")
                        with source:
                            _write_member(current_fd, leaf, source, member.size)
                    else:
                        raise ArchiveExtractionError("archive contains an unsupported member type")
                finally:
                    os.close(current_fd)
        return dest / actual.root_directory
    except ArchiveExtractionError:
        raise
    except (OSError, tarfile.TarError, EOFError):
        raise ArchiveExtractionError("archive extraction failed; discard the disposable workspace") from None
    finally:
        if root_fd >= 0:
            os.close(root_fd)
        if destination_fd >= 0:
            os.close(destination_fd)
