"""Execute one signed, approved OMEGA job in a disposable offline Docker sandbox."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from worker.docker_sandbox import SandboxError, run_docker_sandbox
from worker.job_pipeline import prepare_worker_job
from worker.job_replay import initialize_worker_job_replay_store


class WorkerRunError(RuntimeError):
    """The authenticated worker could not safely process its claimed job."""


def _required_file(name: str) -> Path:
    value = os.getenv(name, "")
    path = Path(value)
    if not value or path.is_symlink() or not path.is_file():
        raise WorkerRunError(f"{name} must name an existing regular file")
    return path


def _worker_client() -> httpx.Client:
    base_url = os.getenv("OMEGA_WORKER_API_URL", "")
    if not base_url.startswith("https://") or len(base_url) > 2048:
        raise WorkerRunError("OMEGA_WORKER_API_URL must be an HTTPS URL")
    client_cert = _required_file("OMEGA_WORKER_CLIENT_CERT_FILE")
    client_key = _required_file("OMEGA_WORKER_CLIENT_KEY_FILE")
    server_ca = _required_file("OMEGA_WORKER_SERVER_CA_FILE")
    return httpx.Client(
        base_url=base_url.rstrip("/"),
        cert=(str(client_cert), str(client_key)),
        verify=str(server_ca),
        timeout=httpx.Timeout(30.0, connect=10.0),
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": "OMEGA-AI-HUB-worker/1"},
    )


def _request(client: httpx.Client, method: str, path: str, **kwargs) -> httpx.Response:
    try:
        response = client.request(method, path, **kwargs)
    except httpx.HTTPError as exc:
        raise WorkerRunError("Worker control API request failed") from exc
    if response.is_redirect:
        raise WorkerRunError("Worker control API redirects are forbidden")
    if response.status_code >= 400:
        raise WorkerRunError(f"Worker control API rejected request with HTTP {response.status_code}")
    return response


def run_once() -> bool:
    """Claim at most one job, verify it, run static checks offline, and settle its lease."""
    public_key_path = _required_file("OMEGA_WORKER_SIGNING_PUBLIC_KEY_FILE")
    replay_path = Path(os.getenv("OMEGA_WORKER_REPLAY_DB", "./data/worker-replay.db"))
    sandbox_image = os.getenv("OMEGA_SANDBOX_IMAGE", "")
    if "@sha256:" not in sandbox_image or len(sandbox_image.rsplit("@sha256:", 1)[-1]) != 64:
        raise WorkerRunError("OMEGA_SANDBOX_IMAGE must be pinned by SHA-256 digest")
    try:
        public_key_pem = public_key_path.read_bytes()
    except OSError as exc:
        raise WorkerRunError("Worker signing public key is unavailable") from exc
    if not public_key_pem or len(public_key_pem) > 16_384:
        raise WorkerRunError("Worker signing public key is invalid")
    key_id = os.getenv("OMEGA_WORKER_SIGNING_KEY_ID", "")
    if not key_id or not key_id.isascii() or not 1 <= len(key_id) <= 128:
        raise WorkerRunError("OMEGA_WORKER_SIGNING_KEY_ID is invalid")

    replay_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(replay_path, timeout=15)
    connection.row_factory = sqlite3.Row
    initialize_worker_job_replay_store(connection)
    client = _worker_client()
    job_id = None
    lease_token = None
    lease_generation = None
    state = "claimed"
    try:
        identity = _request(client, "GET", "/v1/identity").json()
        if "public-web-github-read" not in identity.get("allowed_capability_packs", []):
            raise WorkerRunError("Worker identity is not authorized for the initial capability pack")
        claimed = _request(client, "POST", "/v1/jobs/claim", json={}).json().get("job")
        if claimed is None:
            return False
        job_id = claimed.get("job_id")
        lease_token = claimed.get("lease_token")
        lease_generation = claimed.get("lease_generation")
        if (
            not isinstance(job_id, str) or not job_id
            or not isinstance(lease_token, str) or len(lease_token) < 40
            or isinstance(lease_generation, bool) or not isinstance(lease_generation, int)
            or lease_generation < 1
        ):
            raise WorkerRunError("Worker claim response is malformed")
        envelope = claimed.get("signed_envelope")
        if not isinstance(envelope, dict):
            raise WorkerRunError("Claimed job has no signed envelope")
        raw_envelope = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
        archive_response = _request(
            client, "POST", f"/v1/jobs/{job_id}/archive",
            json={"lease_token": lease_token, "lease_generation": lease_generation},
        )
        archive_bytes = archive_response.content
        expected_digest = claimed.get("archive_sha256")
        response_digest = archive_response.headers.get("x-omega-archive-sha256")
        actual_digest = hashlib.sha256(archive_bytes).hexdigest()
        if (
            not isinstance(expected_digest, str)
            or expected_digest != response_digest
            or actual_digest != expected_digest
        ):
            raise WorkerRunError("Downloaded source archive does not match its signed digest")

        _request(client, "POST", f"/v1/jobs/{job_id}/transition", json={
            "lease_token": lease_token, "lease_generation": lease_generation,
            "target_state": "building",
        })
        state = "building"
        with tempfile.TemporaryDirectory(prefix="omega-worker-job-") as temporary:
            prepared = prepare_worker_job(
                raw_envelope,
                {key_id: public_key_pem},
                archive_bytes,
                connection,
                Path(temporary) / "workspace",
                now=datetime.now(timezone.utc),
            )
            build = prepared.authenticated_job.job["build"]
            entrypoint = build.get("entrypoint")
            if not isinstance(entrypoint, list) or not entrypoint or any(
                not isinstance(item, str) or not item for item in entrypoint
            ):
                raise WorkerRunError("Signed job entrypoint is invalid")
            _request(client, "POST", f"/v1/jobs/{job_id}/transition", json={
                "lease_token": lease_token, "lease_generation": lease_generation,
                "target_state": "scanning",
            })
            state = "scanning"
            _request(client, "POST", f"/v1/jobs/{job_id}/transition", json={
                "lease_token": lease_token, "lease_generation": lease_generation,
                "target_state": "testing",
            })
            state = "testing"
            result = run_docker_sandbox(
                prepared.source_root,
                entrypoint,
                image=sandbox_image,
                timeout_seconds=min(1800, prepared.authenticated_job.job["limits"]["wall_seconds"]),
                memory_limit="512m",
                cpu_limit="1.0",
                pids_limit=min(1024, prepared.authenticated_job.job["limits"]["pids"]),
            )
            if result.exit_code != 0:
                raise SandboxError("Offline sandbox validation failed")
        _request(client, "POST", f"/v1/jobs/{job_id}/transition", json={
            "lease_token": lease_token, "lease_generation": lease_generation,
            "target_state": "succeeded",
        })
        state = "succeeded"
        return True
    except Exception:
        if job_id and lease_token and lease_generation and state not in {"succeeded", "failed", "cancelled"}:
            try:
                _request(client, "POST", f"/v1/jobs/{job_id}/transition", json={
                    "lease_token": lease_token, "lease_generation": lease_generation,
                    "target_state": "failed",
                })
            except Exception:
                pass
        raise
    finally:
        client.close()
        connection.close()


def main() -> int:
    try:
        return 0 if run_once() else 0
    except Exception as exc:
        print(f"OMEGA worker failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
