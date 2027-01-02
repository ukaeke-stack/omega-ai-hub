from __future__ import annotations

import hashlib
import io
import tarfile

import pytest

from worker.archive_verification import (
    ArchiveVerificationError,
    verify_source_archive,
)


def make_archive(entries):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                info.size = 0
                archive.addfile(info)
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = "outside"
                archive.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = "root/file"
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return output.getvalue()


def verify(data, **kwargs):
    return verify_source_archive(data, hashlib.sha256(data).hexdigest(), **kwargs)


def test_verifies_archive_digest_and_safe_source_inventory():
    data = make_archive([
        ("snapshot-root/", b"", "dir"),
        ("snapshot-root/README.md", b"source", "file"),
        ("snapshot-root/pkg/module.py", b"print('not executed')", "file"),
    ])
    result = verify(data)
    assert result.sha256 == hashlib.sha256(data).hexdigest()
    assert result.root_directory == "snapshot-root"
    assert result.regular_file_count == 2
    assert result.unpacked_bytes == len(b"source") + len(b"print('not executed')")


def test_rejects_digest_mismatch():
    data = make_archive([("root/file.txt", b"data", "file")])
    with pytest.raises(ArchiveVerificationError, match="does not match"):
        verify_source_archive(data, "0" * 64)


@pytest.mark.parametrize("name", [
    "../escape.txt",
    "root/../../escape.txt",
    "/absolute.txt",
    r"root\\windows-path.txt",
    "C:/drive-path.txt",
])
def test_rejects_unsafe_member_paths(name):
    data = make_archive([(name, b"x", "file")])
    with pytest.raises(ArchiveVerificationError):
        verify(data)


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_rejects_archive_links(kind):
    data = make_archive([("root/file", b"x", kind)])
    with pytest.raises(ArchiveVerificationError, match="link or special"):
        verify(data)


def test_rejects_duplicate_paths_and_multiple_roots():
    duplicate = make_archive([
        ("root/file", b"a", "file"),
        ("root/file", b"b", "file"),
    ])
    with pytest.raises(ArchiveVerificationError, match="duplicate"):
        verify(duplicate)

    roots = make_archive([
        ("root-a/file", b"a", "file"),
        ("root-b/file", b"b", "file"),
    ])
    with pytest.raises(ArchiveVerificationError, match="top-level"):
        verify(roots)


def test_rejects_size_limits_and_non_tar_bytes():
    data = make_archive([("root/file", b"12345", "file")])
    with pytest.raises(ArchiveVerificationError, match="compressed archive"):
        verify(data, max_archive_bytes=1)
    with pytest.raises(ArchiveVerificationError, match="unpacked size"):
        verify(data, max_unpacked_bytes=4)
    with pytest.raises(ArchiveVerificationError, match="valid readable"):
        verify(b"not a tar archive")
