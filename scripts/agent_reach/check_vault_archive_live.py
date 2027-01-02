"""Credential-free live check for the pinned OMEGA Agent Reach vault archive."""
from __future__ import annotations

import json
import tempfile
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from worker.archive_extraction import extract_verified_source_archive
from worker.archive_verification import verify_source_archive
from worker.snapshot_manifest_verification import verify_agent_reach_snapshot_manifest
from worker.vault_archive import download_vault_archive


CATALOG = ROOT / "vault" / "catalog.json"
UPSTREAM = "https://github.com/Panniantong/Agent-Reach"
UPSTREAM_COMMIT = "6b0b283ef90c6078ba1e49d84bfd8b1b24b05722"
VAULT_REPOSITORY = "ukaeke-stack/omega-vault-agent-reach"


def main() -> int:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    item = next(
        source for source in catalog["sources"]
        if source.get("destination_repository") == VAULT_REPOSITORY
    )
    if (
        item.get("vault_commit") != "5af4126c3dd563fcb2e6bc13ec763218510569e7"
        or item.get("source_commit") != UPSTREAM_COMMIT
        or item.get("upstream_sync") is not False
        or item.get("copy_status") != "verified_snapshot"
    ):
        raise SystemExit("Pinned OMEGA vault catalog identity is invalid")

    downloaded = download_vault_archive(VAULT_REPOSITORY, item["vault_commit"])
    verified_archive = verify_source_archive(downloaded.archive_bytes, downloaded.sha256)
    with tempfile.TemporaryDirectory(prefix="omega-vault-live-check-") as temporary:
        extraction_parent = Path(temporary) / "extraction"
        extraction_parent.mkdir(mode=0o700)
        extraction_destination = extraction_parent / "source"
        extraction_destination.mkdir(mode=0o700)
        root = extract_verified_source_archive(
            downloaded.archive_bytes,
            downloaded.sha256,
            extraction_destination,
            verified=verified_archive,
        )
        verified_snapshot = verify_agent_reach_snapshot_manifest(
            root,
            expected_source_repository=UPSTREAM,
            expected_source_commit=UPSTREAM_COMMIT,
        )
    print(json.dumps({
        "status": "passed",
        "vault_repository": VAULT_REPOSITORY,
        "vault_commit": downloaded.commit_sha,
        "archive_sha256": downloaded.sha256,
        "compressed_bytes": len(downloaded.archive_bytes),
        "source_file_count": verified_snapshot.source_file_count,
        "source_total_bytes": verified_snapshot.source_total_bytes,
        "credentials_used": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
