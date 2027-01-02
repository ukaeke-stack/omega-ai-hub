import hashlib
import json

import pytest

from worker.run_worker import WorkerRunError, _validate_initial_pack_job, _bounded_env_seconds, run_forever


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
