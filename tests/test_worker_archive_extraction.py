from __future__ import annotations

import hashlib
import io
import os
import tarfile

import pytest

from worker.archive_extraction import ArchiveExtractionError, extract_verified_source_archive
from worker.archive_verification import verify_source_archive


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
                info.linkname = "../../outside"
                archive.addfile(info)
            else:
                info.size = len(data)
                info.mode = 0o777
                archive.addfile(info, io.BytesIO(data))
    return output.getvalue()


def test_extracts_verified_files_without_preserving_archive_permissions(tmp_path):
    data = make_archive([
        ("snapshot/", b"", "dir"),
        ("snapshot/pkg/", b"", "dir"),
        ("snapshot/README.md", b"source text", "file"),
        ("snapshot/pkg/module.py", b"print('not run')", "file"),
    ])
    verified = verify_source_archive(data, hashlib.sha256(data).hexdigest())
    result = extract_verified_source_archive(
        data, verified.sha256, tmp_path, verified=verified
    )
    assert result == tmp_path / "snapshot"
    assert (result / "README.md").read_bytes() == b"source text"
    assert (result / "pkg/module.py").read_bytes() == b"print('not run')"
    assert os.stat(result / "README.md").st_mode & 0o777 == 0o600
    assert os.stat(result / "pkg").st_mode & 0o777 == 0o700


def test_refuses_existing_root_and_symlink_destination(tmp_path):
    data = make_archive([("root/file", b"data", "file")])
    (tmp_path / "root").mkdir()
    with pytest.raises(ArchiveExtractionError):
        extract_verified_source_archive(data, hashlib.sha256(data).hexdigest(), tmp_path)

    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(ArchiveExtractionError, match="symlink"):
        extract_verified_source_archive(data, hashlib.sha256(data).hexdigest(), link)


def test_refuses_overwrite_and_bad_verification_record(tmp_path):
    data = make_archive([("root/file", b"data", "file")])
    digest = hashlib.sha256(data).hexdigest()
    (tmp_path / "root").mkdir()
    other = make_archive([("other/file", b"x", "file")])
    other_verified = verify_source_archive(other, hashlib.sha256(other).hexdigest())
    with pytest.raises(ArchiveExtractionError, match="verification record"):
        extract_verified_source_archive(data, digest, tmp_path, verified=other_verified)


def test_rejects_archive_symlink_before_creating_any_content(tmp_path):
    data = make_archive([
        ("root/", b"", "dir"),
        ("root/link", b"", "symlink"),
    ])
    with pytest.raises(ArchiveExtractionError):
        extract_verified_source_archive(data, hashlib.sha256(data).hexdigest(), tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_rejects_symlink_in_ancestor_destination_component(tmp_path):
    data = make_archive([("root/file", b"data", "file")])
    target = tmp_path / "real-parent"
    target.mkdir()
    child = target / "child"
    child.mkdir()
    link = tmp_path / "parent-link"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(ArchiveExtractionError, match="symlink component"):
        extract_verified_source_archive(
            data, hashlib.sha256(data).hexdigest(), link / "child"
        )
    assert list(child.iterdir()) == []
