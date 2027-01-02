import hashlib
import json
import hashlib

import pytest

from worker.run_worker import WorkerRunError, _validate_initial_pack_job, _bounded_env_seconds, _valid_sandbox_image_reference, _verify_persistent_pack_stage, run_forever


def valid_job():
    plan = {
        "capability_pack": "public-web-github-read",
        "entrypoint": "offline-python-ast-validation-v1",
        "source_read_only": True,
        "network_default": "deny",
    }
    entrypoint = [
        "python", "-I", "-S", "-c",
        "import ast,pathlib; root=pathlib.Path('/workspace'); "
        "[ast.parse(p.read_text(encoding='utf-8'), filename=str(p)) "
        "for p in root.rglob('*.py') if p.is_file()]",
    ]
    return {
        "build": {
            "adapter": "python",
            "plan_digest": hashlib.sha256(json.dumps(
                plan, sort_keys=True, separators=(",", ":")
            ).encode()).hexdigest(),
            "entrypoint": entrypoint,
            "source_read_only": True,
        },
        "vault_snapshot": {"repository": "ukaeke-stack/omega-vault-agent-reach"},
    }


def test_worker_accepts_only_exact_initial_offline_plan():
    job = valid_job()
    assert _validate_initial_pack_job(job) == job["build"]["entrypoint"]


def test_worker_rejects_any_other_adapter_command_or_vault():
    for mutate in (
        lambda job: job["build"].update(adapter="container"),
        lambda job: job["build"].update(entrypoint=["python", "-c", "import os; os.system('id')"]),
        lambda job: job["vault_snapshot"].update(repository="attacker/repo"),
        lambda job: job["build"].update(plan_digest="0"*64),
    ):
        job = valid_job()
        mutate(job)
        with pytest.raises(WorkerRunError):
            _validate_initial_pack_job(job)



def test_worker_polling_sleeps_when_no_job_and_stops_cleanly(monkeypatch):
    import worker.run_worker as runner
    calls = []
    monkeypatch.setattr(runner, "run_once", lambda: False)
    def stop(seconds):
        calls.append(seconds)
        raise KeyboardInterrupt
    monkeypatch.setattr(runner.time, "sleep", stop)
    monkeypatch.setenv("OMEGA_WORKER_POLL_INTERVAL_SECONDS", "7")
    monkeypatch.setenv("OMEGA_WORKER_ERROR_BACKOFF_SECONDS", "11")
    assert run_forever() == 0
    assert calls == [1]


@pytest.mark.parametrize("raw", ["0", "301", "-1", "1.5", "true", ""])
def test_worker_poll_interval_rejects_invalid_values(monkeypatch, raw):
    monkeypatch.setenv("OMEGA_WORKER_POLL_INTERVAL_SECONDS", raw)
    with pytest.raises(WorkerRunError):
        _bounded_env_seconds("OMEGA_WORKER_POLL_INTERVAL_SECONDS", 10, 1, 300)



def test_worker_service_stops_without_claiming_when_shutdown_requested(monkeypatch):
    import worker.run_worker as runner
    monkeypatch.setattr(runner, "_STOP_REQUESTED", True)
    monkeypatch.setattr(runner, "run_once", lambda: (_ for _ in ()).throw(AssertionError("must not claim")))
    assert run_forever() == 0



@pytest.mark.parametrize("image", [
    "sha256:" + "a" * 64,
    "python:3.12-slim@sha256:" + "b" * 64,
    "ghcr.io/omega/sandbox:v1@sha256:" + "c" * 64,
])
def test_sandbox_image_accepts_immutable_ids_and_digests(image):
    assert _valid_sandbox_image_reference(image)


@pytest.mark.parametrize("image", [
    "python:3.12-slim",
    "sha256:" + "A" * 64,
    "python@sha256:short",
    "https://example.com/image@sha256:" + "d" * 64,
    "",
])
def test_sandbox_image_rejects_mutable_or_malformed_references(image):
    assert not _valid_sandbox_image_reference(image)


def test_persistent_pack_stage_requires_exact_files_and_hashes(tmp_path):
    expected = {
        "agent_reach/__init__.py", "agent_reach/channels/base.py",
        "agent_reach/channels/web.py", "agent_reach/channels/github.py",
        "agent_reach/channels/__init__.py", "agent_reach/runtime/__init__.py",
        "agent_reach/runtime/result.py", "agent_reach/runtime/run.py",
        "agent_reach/utils/process.py", "agent_reach/utils/text.py",
        "agent_reach/utils/url.py", "omega/adapter.py",
    }
    entries = []
    for relative in sorted(expected):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        data = ("# " + relative + "\\n").encode()
        path.write_bytes(data)
        entries.append({"path": relative, "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    (tmp_path / "INSTALL-MANIFEST.json").write_text(json.dumps({
        "pack": "public-web-github-read",
        "installation_type": "persistent_source_stage",
        "upstream_source_commit": "6b0b283ef90c6078ba1e49d84bfd8b1b24b05722",
        "vault_commit": "5af4126c3dd563fcb2e6bc13ec763218510569e7",
        "allowed_channels": ["web", "github"],
        "activation_state": "disabled",
        "provider_calls_made": False,
        "credentials_loaded": False,
        "third_party_dependencies_installed": [],
        "files": entries,
    }))
    manifest = _verify_persistent_pack_stage(
        tmp_path,
        source_commit="6b0b283ef90c6078ba1e49d84bfd8b1b24b05722",
        vault_commit="5af4126c3dd563fcb2e6bc13ec763218510569e7",
    )
    assert manifest["installation_type"] == "persistent_source_stage"
    (tmp_path / "omega/adapter.py").write_text("tampered")
    with pytest.raises(WorkerRunError, match="digest or size mismatch"):
        _verify_persistent_pack_stage(
            tmp_path,
            source_commit="6b0b283ef90c6078ba1e49d84bfd8b1b24b05722",
            vault_commit="5af4126c3dd563fcb2e6bc13ec763218510569e7",
        )
