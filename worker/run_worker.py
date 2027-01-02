"""Execute one signed, approved OMEGA job in a disposable offline Docker sandbox."""
from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from worker.docker_sandbox import SandboxError, run_docker_sandbox
from worker.job_pipeline import prepare_worker_job
from worker.job_replay import initialize_worker_job_replay_store


_STOP_REQUESTED = False


def _request_stop(signum, frame) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True


def _stop_requested() -> bool:
    return _STOP_REQUESTED


class WorkerRunError(RuntimeError):
    """The authenticated worker could not safely process its claimed job."""


def _required_file(name: str, *, secret: bool = False) -> Path:
    value = os.getenv(name, "")
    path = Path(value)
    if not value or path.is_symlink() or not path.is_file():
        raise WorkerRunError(f"{name} must name an existing regular file")
    if secret and os.name == "posix" and path.stat().st_mode & 0o077:
        raise WorkerRunError(f"{name} permissions must be restricted to the worker owner")
    return path


def _worker_client() -> httpx.Client:
    base_url = os.getenv("OMEGA_WORKER_API_URL", "")
    if not base_url.startswith("https://") or len(base_url) > 2048:
        raise WorkerRunError("OMEGA_WORKER_API_URL must be an HTTPS URL")
    identity_dir = os.getenv("OMEGA_WORKER_CLIENT_IDENTITY_DIR", "")
    if identity_dir:
        current = Path(identity_dir) / "current"
        if not current.is_symlink():
            raise WorkerRunError("Worker client identity current-generation symlink is missing")
        client_cert = _required_file(str(current / "client.crt"))
        client_key = _required_file(str(current / "client.key"), secret=True)
    else:
        client_cert = _required_file("OMEGA_WORKER_CLIENT_CERT_FILE")
        client_key = _required_file("OMEGA_WORKER_CLIENT_KEY_FILE", secret=True)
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


def _atomic_private_write(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=".omega-pending-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _renew_worker_certificate(client: httpx.Client) -> bool:
    """Rotate the worker's mTLS key/certificate before the 15-minute lease expires."""
    configured = os.getenv("OMEGA_WORKER_CLIENT_IDENTITY_DIR", "")
    if not configured:
        return False
    identity_dir = Path(configured)
    if identity_dir.is_symlink():
        raise WorkerRunError("Worker identity directory must not be a symlink")
    current = identity_dir / "current"
    if not current.is_symlink():
        raise WorkerRunError("Worker identity generation symlink is missing")
    try:
        current_target = Path(os.readlink(current))
        if current_target.is_absolute() or len(current_target.parts) != 1 or not current_target.name.startswith("generation-"):
            raise WorkerRunError("Worker identity symlink target is invalid")
    except OSError as exc:
        raise WorkerRunError("Worker identity symlink cannot be read") from exc
    cert_path = current / "client.crt"
    try:
        current_cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        remaining = current_cert.not_valid_after_utc - datetime.now(timezone.utc)
    except (OSError, ValueError) as exc:
        raise WorkerRunError("Current worker client certificate is invalid") from exc
    if remaining > timedelta(minutes=5):
        return False
    pending_key = identity_dir / "pending-client.key"
    pending_csr = identity_dir / "pending-client.csr"
    try:
        if pending_key.exists() != pending_csr.exists():
            raise WorkerRunError("Incomplete pending worker identity rotation")
        if pending_key.exists():
            private_pem = pending_key.read_bytes()
            csr_pem = pending_csr.read_bytes()
            private_key = serialization.load_pem_private_key(private_pem, password=None)
            csr = x509.load_pem_x509_csr(csr_pem)
            if not csr.is_signature_valid:
                raise WorkerRunError("Pending worker certificate request is invalid")
        else:
            private_key = ec.generate_private_key(ec.SECP256R1())
            private_pem = private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            identity = _request(client, "GET", "/v1/identity").json()
            worker_id = identity.get("worker_id")
            if not isinstance(worker_id, str) or not worker_id:
                raise WorkerRunError("Authenticated worker identity is malformed")
            csr = (
                x509.CertificateSigningRequestBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, worker_id)]))
                .add_extension(
                    x509.SubjectAlternativeName([
                        x509.UniformResourceIdentifier(f"spiffe://omega/worker/{worker_id}")
                    ]),
                    critical=False,
                )
                .sign(private_key, hashes.SHA256())
            )
            csr_pem = csr.public_bytes(serialization.Encoding.PEM)
            _atomic_private_write(pending_key, private_pem)
            _atomic_private_write(pending_csr, csr_pem)
        response = _request(
            client, "POST", "/v1/certificates/renew",
            json={"csr_pem": csr_pem.decode("ascii")},
        ).json()
        certificate_pem = response.get("certificate_pem")
        if not isinstance(certificate_pem, str) or len(certificate_pem) > 16_384:
            raise WorkerRunError("Worker certificate renewal response is malformed")
        new_cert = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
        returned_fingerprint = response.get("fingerprint_sha256")
        if returned_fingerprint != new_cert.fingerprint(hashes.SHA256()).hex():
            raise WorkerRunError("Renewed worker certificate fingerprint does not match the API response")
        ca_pem = _required_file("OMEGA_WORKER_SERVER_CA_FILE").read_bytes()
        ca_cert = x509.load_pem_x509_certificate(ca_pem)
        new_cert.verify_directly_issued_by(ca_cert)
        certificate_now = datetime.now(timezone.utc)
        if (
            new_cert.not_valid_before_utc > certificate_now + timedelta(seconds=30)
            or new_cert.not_valid_after_utc <= certificate_now
            or new_cert.not_valid_after_utc - new_cert.not_valid_before_utc > timedelta(minutes=15)
        ):
            raise WorkerRunError("Renewed worker certificate validity interval is invalid")
        eku = new_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            raise WorkerRunError("Renewed worker certificate lacks client-auth usage")
        if new_cert.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ) != private_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ):
            raise WorkerRunError("Renewed worker certificate does not match pending private key")
        identity = _request(client, "GET", "/v1/identity").json()
        worker_id = identity.get("worker_id")
        san = new_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if san.get_values_for_type(x509.UniformResourceIdentifier) != [
            f"spiffe://omega/worker/{worker_id}"
        ]:
            raise WorkerRunError("Renewed worker certificate has an unexpected identity")
        generation_name = "generation-" + uuid.uuid4().hex
        generation = identity_dir / generation_name
        generation.mkdir(mode=0o700)
        (generation / "client.crt").write_bytes(new_cert.public_bytes(serialization.Encoding.PEM))
        (generation / "client.key").write_bytes(private_pem)
        os.chmod(generation / "client.crt", 0o600)
        os.chmod(generation / "client.key", 0o600)
        temporary_link = identity_dir / (".current-" + uuid.uuid4().hex)
        os.symlink(generation_name, temporary_link)
        os.replace(temporary_link, current)
        pending_key.unlink(missing_ok=True)
        pending_csr.unlink(missing_ok=True)
        return True
    except WorkerRunError:
        raise
    except (OSError, ValueError, KeyError, TypeError, httpx.HTTPError) as exc:
        raise WorkerRunError("Worker mTLS certificate renewal failed") from exc


def _cleanup_old_identity_generations(identity_dir: Path) -> None:
    current = identity_dir / "current"
    if not current.is_symlink():
        raise WorkerRunError("Worker identity generation symlink is missing")
    target = Path(os.readlink(current))
    if target.is_absolute() or len(target.parts) != 1 or not target.name.startswith("generation-"):
        raise WorkerRunError("Worker identity symlink target is invalid")
    for generation in identity_dir.iterdir():
        if generation.name == target.name or not generation.name.startswith("generation-"):
            continue
        if generation.is_symlink() or not generation.is_dir():
            raise WorkerRunError("Unexpected worker identity generation entry")
        for filename in ("client.crt", "client.key"):
            (generation / filename).unlink(missing_ok=True)
        generation.rmdir()


def _verify_persistent_pack_stage(
    destination: Path, *, source_commit: str, vault_commit: str
) -> dict[str, Any]:
    manifest_path = destination / "INSTALL-MANIFEST.json"
    if destination.is_symlink() or manifest_path.is_symlink() or not manifest_path.is_file():
        raise WorkerRunError("Persistent source stage manifest is missing or unsafe")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkerRunError("Persistent source stage manifest is invalid") from exc
    expected = {
        "agent_reach/__init__.py", "agent_reach/channels/base.py",
        "agent_reach/channels/web.py", "agent_reach/channels/github.py",
        "agent_reach/channels/__init__.py", "agent_reach/runtime/__init__.py",
        "agent_reach/runtime/result.py", "agent_reach/runtime/run.py",
        "agent_reach/utils/process.py", "agent_reach/utils/text.py",
        "agent_reach/utils/url.py", "omega/adapter.py",
    }
    if (
        not isinstance(manifest, dict)
        or manifest.get("pack") != "public-web-github-read"
        or manifest.get("installation_type") != "persistent_source_stage"
        or manifest.get("upstream_source_commit") != source_commit
        or manifest.get("vault_commit") != vault_commit
        or manifest.get("allowed_channels") != ["web", "github"]
        or manifest.get("activation_state") != "disabled"
        or manifest.get("provider_calls_made") is not False
        or manifest.get("credentials_loaded") is not False
        or manifest.get("third_party_dependencies_installed") != []
        or not isinstance(manifest.get("files"), list)
    ):
        raise WorkerRunError("Persistent source stage manifest violates OMEGA policy")
    seen: set[str] = set()
    for entry in manifest["files"]:
        if not isinstance(entry, dict):
            raise WorkerRunError("Persistent source stage file inventory is malformed")
        relative = entry.get("path")
        if not isinstance(relative, str) or relative in seen:
            raise WorkerRunError("Persistent source stage contains a duplicate or invalid path")
        path = Path(relative)
        if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
            raise WorkerRunError("Persistent source stage contains an unsafe path")
        target = destination / path
        if target.is_symlink() or not target.is_file():
            raise WorkerRunError("Persistent source stage file is missing or unsafe")
        data = target.read_bytes()
        if (
            isinstance(entry.get("size_bytes"), bool)
            or not isinstance(entry.get("size_bytes"), int)
            or len(data) != entry["size_bytes"]
            or entry.get("sha256") != hashlib.sha256(data).hexdigest()
        ):
            raise WorkerRunError("Persistent source stage file digest or size mismatch")
        seen.add(relative)
    actual = {
        path.relative_to(destination).as_posix()
        for path in destination.rglob("*")
        if path.is_file() and path.name != "INSTALL-MANIFEST.json"
    }
    if seen != expected or actual != expected:
        raise WorkerRunError("Persistent source stage file inventory does not match the approved pack")
    return manifest


def _validate_initial_pack_job(job: dict[str, Any]) -> list[str]:
    """Refuse any build plan other than the signed offline Agent Reach AST check."""
    expected_plan = {
        "capability_pack": "public-web-github-read",
        "entrypoint": "offline-python-ast-validation-v1",
        "source_read_only": True,
        "network_default": "deny",
    }
    expected_digest = hashlib.sha256(
        json.dumps(expected_plan, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    expected_entrypoint = [
        "python", "-I", "-S", "-c",
        "import ast,pathlib; root=pathlib.Path('/workspace'); "
        "[ast.parse(p.read_text(encoding='utf-8'), filename=str(p)) "
        "for p in root.rglob('*.py') if p.is_file()]",
    ]
    build = job.get("build")
    snapshot = job.get("vault_snapshot")
    if (
        not isinstance(build, dict)
        or build.get("adapter") != "python"
        or build.get("plan_digest") != expected_digest
        or build.get("entrypoint") != expected_entrypoint
        or build.get("source_read_only") is not True
        or not isinstance(snapshot, dict)
        or snapshot.get("repository") != "ukaeke-stack/omega-vault-agent-reach"
    ):
        raise WorkerRunError("Signed job is outside the initial offline Agent Reach build plan")
    return expected_entrypoint


def _valid_sandbox_image_reference(value: str) -> bool:
    if re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        return True
    if "://" in value or value.startswith("/") or value.endswith("/"):
        return False
    return bool(re.fullmatch(
        r"(?:[a-z0-9.-]+(?::[0-9]{1,5})?/)?[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64}",
        value,
    ))


def _download_archive(
    client: httpx.Client,
    *,
    job_id: str,
    lease_token: str,
    lease_generation: int,
    expected_digest: str,
) -> bytes:
    """Stream a bounded archive and verify its digest before returning bytes."""
    maximum = 25 * 1024 * 1024
    if not isinstance(expected_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise WorkerRunError("Claimed source archive digest is malformed")
    try:
        with client.stream(
            "POST",
            f"/v1/jobs/{job_id}/archive",
            json={"lease_token": lease_token, "lease_generation": lease_generation},
        ) as response:
            if response.is_redirect or response.status_code != 200:
                raise WorkerRunError(
                    f"Worker archive endpoint rejected request with HTTP {response.status_code}"
                )
            content_encoding = response.headers.get("content-encoding", "identity").lower()
            if content_encoding not in {"", "identity"}:
                raise WorkerRunError("Compressed archive HTTP content encoding is not permitted")
            declared = response.headers.get("content-length")
            if declared is not None:
                if not re.fullmatch(r"[0-9]{1,10}", declared) or int(declared) > maximum:
                    raise WorkerRunError("Source archive exceeds the compressed size limit")
            response_digest = response.headers.get("x-omega-archive-sha256")
            if response_digest != expected_digest:
                raise WorkerRunError("Archive endpoint digest does not match the signed job")
            chunks: list[bytes] = []
            total = 0
            digest = hashlib.sha256()
            for chunk in response.iter_raw():
                if not chunk:
                    continue
                total += len(chunk)
                if total > maximum:
                    raise WorkerRunError("Source archive exceeds the compressed size limit")
                digest.update(chunk)
                chunks.append(chunk)
            if declared is not None and total != int(declared):
                raise WorkerRunError("Source archive response length did not match Content-Length")
            if digest.hexdigest() != expected_digest:
                raise WorkerRunError("Downloaded source archive does not match its signed digest")
            if total == 0:
                raise WorkerRunError("Downloaded source archive is empty")
            return b"".join(chunks)
    except WorkerRunError:
        raise
    except httpx.HTTPError as exc:
        raise WorkerRunError("Worker source archive download failed") from exc


def run_once() -> bool:
    """Claim at most one job, verify it, run static checks offline, and settle its lease."""
    public_key_path = _required_file("OMEGA_WORKER_SIGNING_PUBLIC_KEY_FILE")
    replay_path = Path(os.getenv("OMEGA_WORKER_REPLAY_DB", "./data/worker-replay.db"))
    sandbox_image = os.getenv("OMEGA_SANDBOX_IMAGE", "")
    if not _valid_sandbox_image_reference(sandbox_image):
        raise WorkerRunError("OMEGA_SANDBOX_IMAGE must be an immutable image ID or repository@sha256 digest")
    try:
        public_key_pem = public_key_path.read_bytes()
    except OSError as exc:
        raise WorkerRunError("Worker signing public key is unavailable") from exc
    if not public_key_pem or len(public_key_pem) > 16_384:
        raise WorkerRunError("Worker signing public key is invalid")
    key_id = os.getenv("OMEGA_WORKER_SIGNING_KEY_ID", "")
    if not key_id or not key_id.isascii() or not 1 <= len(key_id) <= 128:
        raise WorkerRunError("OMEGA_WORKER_SIGNING_KEY_ID is invalid")

    replay_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if replay_path.is_symlink():
        raise WorkerRunError("Worker replay database must not be a symlink")
    if replay_path.exists() and os.name == "posix" and replay_path.stat().st_mode & 0o077:
        raise WorkerRunError("Worker replay database permissions must be owner-only")
    previous_umask = os.umask(0o077) if os.name == "posix" else None
    try:
        connection = sqlite3.connect(replay_path, timeout=15)
    finally:
        if previous_umask is not None:
            os.umask(previous_umask)
    if os.name == "posix":
        os.chmod(replay_path, 0o600)
    connection.row_factory = sqlite3.Row
    initialize_worker_job_replay_store(connection)
    client = None
    job_id = None
    lease_token = None
    lease_generation = None
    state = "claimed"
    try:
        client = _worker_client()
        identity = _request(client, "GET", "/v1/identity").json()
        rotated = _renew_worker_certificate(client)
        if rotated:
            client.close()
            client = _worker_client()
            identity = _request(client, "GET", "/v1/identity").json()
        _request(client, "POST", "/v1/certificates/activate", json={})
        identity_dir = os.getenv("OMEGA_WORKER_CLIENT_IDENTITY_DIR", "")
        if identity_dir:
            _cleanup_old_identity_generations(Path(identity_dir))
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
        archive_bytes = _download_archive(
            client,
            job_id=job_id,
            lease_token=lease_token,
            lease_generation=lease_generation,
            expected_digest=claimed.get("archive_sha256"),
        )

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
            entrypoint = _validate_initial_pack_job(prepared.authenticated_job.job)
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
            def renew_lease() -> None:
                _request(client, "POST", f"/v1/jobs/{job_id}/heartbeat", json={
                    "lease_token": lease_token, "lease_generation": lease_generation,
                })

            result = run_docker_sandbox(
                prepared.source_root,
                entrypoint,
                image=sandbox_image,
                timeout_seconds=min(240, prepared.authenticated_job.job["limits"]["wall_seconds"]),
                memory_limit="512m",
                cpu_limit="1.0",
                pids_limit=min(1024, prepared.authenticated_job.job["limits"]["pids"]),
                heartbeat_callback=renew_lease,
                stop_requested=_stop_requested,
            )
            if result.exit_code != 0:
                raise SandboxError("Offline sandbox validation failed")

            # Persist only the OMEGA-reviewed source closure after offline AST validation.
            # The upstream source is copied as data; no upstream setup/install hook runs.
            install_root = Path(os.getenv(
                "OMEGA_WORKER_INSTALL_ROOT", "/var/lib/omega-worker/installed-packs"
            ))
            for component in (install_root, *install_root.parents):
                if component.is_symlink():
                    raise WorkerRunError("Worker install path must not contain symlinks")
            install_root.mkdir(parents=True, exist_ok=True, mode=0o700)
            install_root_stat = install_root.stat()
            if install_root_stat.st_uid != os.geteuid() or install_root_stat.st_mode & 0o077:
                raise WorkerRunError("Worker install root must be private and owned by the worker")
            pack_root = install_root / "agent-reach-public-read"
            if pack_root.is_symlink():
                raise WorkerRunError("Worker capability pack directory must not be a symlink")
            pack_root.mkdir(mode=0o700, exist_ok=True)
            pack_root_stat = pack_root.stat()
            if pack_root_stat.st_uid != os.geteuid() or pack_root_stat.st_mode & 0o077:
                raise WorkerRunError("Worker capability pack directory must be private")
            pack_destination = pack_root / prepared.authenticated_job.job["vault_snapshot"]["commit_sha"]
            if pack_destination.exists() or pack_destination.is_symlink():
                raise WorkerRunError("This immutable Agent Reach source revision is already staged")
            installer = Path(__file__).resolve().parents[1] / "scripts/agent_reach/install_capability_pack.py"
            adapter = Path(__file__).resolve().parents[1] / "integrations/agent_reach/adapter.py"
            try:
                stage = subprocess.run(
                    [
                        sys.executable, "-I", "-S", str(installer),
                        "--source", str(prepared.source_root),
                        "--pack", "public-web-github-read",
                        "--destination", str(pack_destination),
                        "--adapter", str(adapter),
                        "--installation-type", "persistent_source_stage",
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=30,
                    check=False,
                    shell=False,
                    close_fds=True,
                    env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/tmp"},
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                if pack_destination.is_dir() and not pack_destination.is_symlink():
                    shutil.rmtree(pack_destination)
                raise WorkerRunError("Reviewed public-read source staging process failed") from exc
            if stage.returncode != 0:
                if pack_destination.is_dir() and not pack_destination.is_symlink():
                    shutil.rmtree(pack_destination)
                raise WorkerRunError("Reviewed public-read source staging failed")
            manifest_path = pack_destination / "INSTALL-MANIFEST.json"
            try:
                install_manifest = _verify_persistent_pack_stage(
                    pack_destination,
                    source_commit=prepared.authenticated_job.job["source"]["commit_sha"],
                    vault_commit=prepared.authenticated_job.job["vault_snapshot"]["commit_sha"],
                )
            except Exception:
                if pack_destination.is_dir() and not pack_destination.is_symlink():
                    shutil.rmtree(pack_destination)
                raise
        _request(client, "POST", f"/v1/jobs/{job_id}/transition", json={
            "lease_token": lease_token, "lease_generation": lease_generation,
            "target_state": "succeeded",
        })
        state = "succeeded"
        return True
    except Exception:
        if job_id and lease_token and lease_generation and state not in {"succeeded", "failed", "cancelled"}:
            # A cancellation acknowledgement is accepted only when the control
            # plane has actually requested cancellation; otherwise mark failure.
            try:
                _request(client, "POST", f"/v1/jobs/{job_id}/cancel-ack", json={
                    "lease_token": lease_token, "lease_generation": lease_generation,
                })
            except Exception:
                try:
                    _request(client, "POST", f"/v1/jobs/{job_id}/transition", json={
                        "lease_token": lease_token, "lease_generation": lease_generation,
                        "target_state": "failed",
                    })
                except Exception:
                    pass
        raise
    finally:
        if client is not None:
            client.close()
        connection.close()


def _bounded_env_seconds(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(name, str(default))
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise WorkerRunError(f"{name} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise WorkerRunError(f"{name} must be between {minimum} and {maximum}")
    return value


def _wait_for_next_poll(seconds: int) -> None:
    deadline = time.monotonic() + seconds
    while not _stop_requested():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(1, remaining))


def run_forever() -> int:
    """Continuously poll the authenticated control plane with bounded backoff."""
    poll_seconds = _bounded_env_seconds("OMEGA_WORKER_POLL_INTERVAL_SECONDS", 10, 1, 300)
    error_backoff = _bounded_env_seconds("OMEGA_WORKER_ERROR_BACKOFF_SECONDS", 30, 1, 600)
    while not _stop_requested():
        try:
            processed = run_once()
            if not processed:
                _wait_for_next_poll(poll_seconds)
        except KeyboardInterrupt:
            return 0
        except Exception as exc:
            if _stop_requested():
                return 0
            print(f"OMEGA worker failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            _wait_for_next_poll(error_backoff)
    return 0


def main() -> int:
    global _STOP_REQUESTED
    _STOP_REQUESTED = False
    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)
    if sys.argv[1:] == ["--once"]:
        try:
            run_once()
            return 0
        except Exception as exc:
            print(f"OMEGA worker failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
    if sys.argv[1:]:
        print("Usage: python -m worker.run_worker [--once]", file=sys.stderr)
        return 2
    try:
        return run_forever()
    except Exception as exc:
        print(f"OMEGA worker startup failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
