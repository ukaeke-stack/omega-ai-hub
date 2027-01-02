import subprocess
from pathlib import Path

import pytest

from worker.docker_sandbox import SandboxError, run_docker_sandbox


def docker_stub(tmp_path, body="exit 0"):
    path = tmp_path / "docker"
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(0o755)
    return str(path)


def test_docker_sandbox_builds_restricted_invocation(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    args_file = tmp_path / "args.txt"
    docker = docker_stub(tmp_path, f'printf "%s\n" "$@" > "{args_file}"\nprintf ok')
    result = run_docker_sandbox(
        source, ["python", "-I", "-S", "build.py"],
        image="python@sha256:" + "a" * 64, docker_executable=docker,
    )
    args = args_file.read_text().splitlines()
    for required in (
        "--cidfile", "--network=none", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true", "--pids-limit",
        "--memory", "--cpus", "--user", "65532:65532",
        "--mount", "--workdir", "/workspace", "--pull=never",
    ):
        assert required in args
    assert any(item.endswith(",readonly") for item in args)
    assert result.exit_code == 0 and result.stdout == "ok"


@pytest.mark.parametrize("image", [
    "python:3.12-slim", "python@sha256:NOT_A_DIGEST",
    "https://example.com/image@sha256:" + "d" * 64,
    "python@sha256:" + "A" * 64, "",
])
def test_rejects_mutable_or_invalid_image(image, tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    with pytest.raises(SandboxError):
        run_docker_sandbox(source, ["python", "build.py"], image=image,
                           docker_executable=docker_stub(tmp_path))


def test_rejects_symlink_source_root(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    link = tmp_path / "link"
    link.symlink_to(source, target_is_directory=True)
    with pytest.raises(SandboxError, match="real directory"):
        run_docker_sandbox(link, ["python"], image="python@sha256:" + "a" * 64,
                           docker_executable=docker_stub(tmp_path))


def test_rejects_shell_string_and_invalid_limits(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    docker = docker_stub(tmp_path)
    common = dict(source_root=source, image="python@sha256:" + "a" * 64,
                  docker_executable=docker)
    with pytest.raises(SandboxError):
        run_docker_sandbox(argv="python build.py", **common)
    with pytest.raises(SandboxError):
        run_docker_sandbox(argv=["python"], timeout_seconds=True, **common)
    with pytest.raises(SandboxError):
        run_docker_sandbox(argv=["python"], pids_limit=1, **common)


def test_timeout_fails_closed(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    docker = docker_stub(tmp_path, "sleep 2")
    with pytest.raises(SandboxError, match="time limit"):
        run_docker_sandbox(source, ["python"], image="python@sha256:" + "a" * 64,
                           docker_executable=docker, timeout_seconds=1)





def test_shutdown_signal_terminates_active_container(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    removed = tmp_path / "removed.txt"
    cid = "b" * 64
    body = (
        f'if [ "$1" = "rm" ]; then printf "%s" "$3" > "{removed}"; exit 0; fi\n'
        f'while [ "$#" -gt 0 ]; do if [ "$1" = "--cidfile" ]; then shift; printf "%s" "{cid}" > "$1"; fi; shift; done\n'
        "sleep 5"
    )
    docker = docker_stub(tmp_path, body)
    checks = iter([False, True])
    with pytest.raises(SandboxError, match="shutdown"):
        run_docker_sandbox(
            source, ["python"], image="python@sha256:" + "a" * 64,
            docker_executable=docker, timeout_seconds=10,
            stop_requested=lambda: next(checks, True),
        )
    assert removed.read_text() == cid


def test_worker_lease_heartbeat_runs_before_and_during_sandbox(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    calls = []
    docker = docker_stub(tmp_path, "sleep 2")
    result = run_docker_sandbox(
        source, ["python"], image="python@sha256:" + "a" * 64,
        docker_executable=docker, timeout_seconds=5,
        heartbeat_callback=lambda: calls.append("heartbeat"),
        heartbeat_interval_seconds=1,
    )
    assert result.exit_code == 0
    assert len(calls) >= 2


def test_heartbeat_failure_prevents_sandbox_start(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    args_file = tmp_path / "args.txt"
    docker = docker_stub(tmp_path, f'printf "%s\n" "$@" > "{args_file}"')
    def fail_heartbeat():
        raise RuntimeError("lease revoked")
    with pytest.raises(RuntimeError, match="lease revoked"):
        run_docker_sandbox(
            source, ["python"], image="python@sha256:" + "a" * 64,
            docker_executable=docker, heartbeat_callback=fail_heartbeat,
        )
    assert not args_file.exists()


def test_timeout_removes_container_from_docker_daemon(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    removed = tmp_path / "removed.txt"
    cid = "a" * 64
    body = (
        f'if [ "$1" = "rm" ]; then printf "%s" "$3" > "{removed}"; exit 0; fi\n'
        f'while [ "$#" -gt 0 ]; do if [ "$1" = "--cidfile" ]; then shift; printf "%s" "{cid}" > "$1"; fi; shift; done\n'
        "sleep 2"
    )
    docker = docker_stub(tmp_path, body)
    with pytest.raises(SandboxError, match="time limit"):
        run_docker_sandbox(
            source, ["python"], image="python@sha256:" + "a" * 64,
            docker_executable=docker, timeout_seconds=1,
        )
    assert removed.read_text() == cid


def test_output_is_bounded_and_kills_process_group(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    docker = docker_stub(tmp_path, "yes x")
    with pytest.raises(SandboxError, match="output exceeded"):
        run_docker_sandbox(source, ["python"], image="python@sha256:" + "a" * 64,
                           docker_executable=docker, timeout_seconds=5)


def test_accepts_immutable_local_image_id(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    args_file = tmp_path / "args.txt"
    docker = docker_stub(tmp_path, f'printf "%s\\n" "$@" > "{args_file}"')
    image_id = "sha256:" + "e" * 64
    result = run_docker_sandbox(
        source, ["python", "-I", "-S", "build.py"],
        image=image_id, docker_executable=docker,
    )
    assert result.exit_code == 0
    assert image_id in args_file.read_text().splitlines()
