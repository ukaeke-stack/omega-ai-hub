"""Fail-closed Docker sandbox for untrusted, credential-free source workloads.

The host worker must itself be isolated and trusted. Docker daemon access is
host-equivalent authority and must never be exposed inside the sandbox.
"""
from __future__ import annotations

import os
import re
import selectors
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence


class SandboxError(RuntimeError):
    """Sandbox configuration or execution failed closed."""


_IMAGE = re.compile(r"(?:sha256:[0-9a-f]{64}|(?![A-Za-z][A-Za-z0-9+.-]*://)[^\s@]+@sha256:[0-9a-f]{64})")
_MAX_ARGS = 128
_MAX_ARG_BYTES = 4096
_MAX_OUTPUT = 1_048_576


@dataclass(frozen=True)
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float


def _validate_argv(argv: Sequence[str]) -> tuple[str, ...]:
    if isinstance(argv, (str, bytes)) or not isinstance(argv, (list, tuple)) or not argv:
        raise SandboxError("Command must be a non-empty argument list")
    if len(argv) > _MAX_ARGS:
        raise SandboxError("Command contains too many arguments")
    result = []
    for item in argv:
        if not isinstance(item, str) or not item or "\x00" in item or len(item.encode("utf-8")) > _MAX_ARG_BYTES:
            raise SandboxError("Command contains an invalid argument")
        result.append(item)
    return tuple(result)


def _terminate_process_group(process: subprocess.Popen) -> None:
    """Kill the entire Docker CLI process group, including lingering descendants."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass


def _terminate_container(docker_executable: str, cid_file: Path) -> None:
    """Remove a timed-out container by daemon ID after terminating the CLI."""
    if cid_file.is_symlink() or not cid_file.is_file():
        return
    try:
        container_id = cid_file.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        raise SandboxError("Could not read timed-out Docker container ID") from exc
    if not re.fullmatch(r"[0-9a-f]{64}", container_id):
        raise SandboxError("Timed-out Docker container ID is invalid")
    try:
        result = subprocess.run(
            [docker_executable, "rm", "-f", container_id],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
            shell=False,
            close_fds=True,
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SandboxError("Could not stop timed-out Docker container") from exc
    if result.returncode != 0:
        error = result.stderr.decode("utf-8", errors="replace").lower()
        if "no such container" not in error and "no such object" not in error:
            raise SandboxError("Docker daemon did not confirm container cleanup")


def run_docker_sandbox(
    source_root: str | Path,
    argv: Sequence[str],
    *,
    image: str,
    timeout_seconds: int = 300,
    memory_limit: str = "512m",
    cpu_limit: str = "1.0",
    pids_limit: int = 128,
    docker_executable: str = "/usr/bin/docker",
    heartbeat_callback: Callable[[], None] | None = None,
    heartbeat_interval_seconds: int = 30,
    stop_requested: Callable[[], bool] | None = None,
) -> SandboxResult:
    """Run a command with no network, credentials, writable source or host mounts."""
    command = _validate_argv(argv)
    if not isinstance(image, str) or not _IMAGE.fullmatch(image):
        raise SandboxError("Sandbox image must be pinned by an immutable SHA-256 digest")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 1800:
        raise SandboxError("timeout_seconds must be an integer between 1 and 1800")
    if isinstance(pids_limit, bool) or not isinstance(pids_limit, int) or not 16 <= pids_limit <= 1024:
        raise SandboxError("pids_limit must be an integer between 16 and 1024")
    if memory_limit not in {"256m", "512m", "1g", "2g"}:
        raise SandboxError("Unsupported memory limit")
    if cpu_limit not in {"0.5", "1.0", "2.0"}:
        raise SandboxError("Unsupported CPU limit")
    if heartbeat_callback is not None and not callable(heartbeat_callback):
        raise SandboxError("heartbeat_callback must be callable")
    if stop_requested is not None and not callable(stop_requested):
        raise SandboxError("stop_requested must be callable")
    if isinstance(heartbeat_interval_seconds, bool) or not isinstance(heartbeat_interval_seconds, int) or not 1 <= heartbeat_interval_seconds <= 300:
        raise SandboxError("heartbeat interval must be an integer between 1 and 300 seconds")
    if not isinstance(docker_executable, str) or not os.path.isabs(docker_executable):
        raise SandboxError("Docker executable must be an absolute path")
    if not Path(docker_executable).is_file() or not os.access(docker_executable, os.X_OK):
        raise SandboxError("Docker executable is unavailable")
    root = Path(source_root)
    if root.is_symlink() or not root.is_dir():
        raise SandboxError("Source root must be a real directory")
    root = root.resolve(strict=True)

    docker_args = [
        docker_executable, "run", "--rm", "--pull=never",
        "--network=none", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit", str(pids_limit),
        "--memory", memory_limit, "--cpus", cpu_limit,
        "--user", "65532:65532",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
        "--mount", f"type=bind,src={root},dst=/workspace,readonly",
        "--workdir", "/workspace",
        "--env", "HOME=/tmp",
        "--env", "PYTHONDONTWRITEBYTECODE=1",
        "--entrypoint", command[0],
        image, *command[1:],
    ]
    if os.name != "posix":
        raise SandboxError("Docker sandbox runner requires a POSIX worker host")
    cid_directory = tempfile.TemporaryDirectory(prefix="omega-docker-cid-")
    cid_file = Path(cid_directory.name) / "container-id"
    docker_args[3:3] = ["--cidfile", str(cid_file)]
    started = time.monotonic()
    deadline = started + timeout_seconds
    last_heartbeat = started
    process = None
    stdout_buffer = bytearray()
    stderr_buffer = bytearray()
    try:
        if heartbeat_callback is not None:
            heartbeat_callback()
            last_heartbeat = time.monotonic()
        process = subprocess.Popen(
            docker_args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            close_fds=True,
            start_new_session=True,
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
        )
        assert process.stdout is not None and process.stderr is not None
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ, stdout_buffer)
        selector.register(process.stderr, selectors.EVENT_READ, stderr_buffer)
        while selector.get_map():
            if stop_requested is not None and stop_requested():
                raise SandboxError("Worker shutdown requested")
            current = time.monotonic()
            remaining = deadline - current
            if remaining <= 0:
                raise SandboxError("Sandbox execution exceeded its time limit")
            if heartbeat_callback is not None and current - last_heartbeat >= heartbeat_interval_seconds:
                heartbeat_callback()
                last_heartbeat = time.monotonic()
            for key, _ in selector.select(min(remaining, 0.25)):
                chunk = os.read(key.fileobj.fileno(), 65_536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                target = key.data
                if len(target) + len(chunk) > _MAX_OUTPUT:
                    raise SandboxError("Sandbox output exceeded its configured limit")
                target.extend(chunk)
        process.wait(timeout=max(0.1, deadline - time.monotonic()))
    except SandboxError:
        raise
    except subprocess.TimeoutExpired as exc:
        raise SandboxError("Sandbox execution exceeded its time limit") from exc
    except OSError as exc:
        raise SandboxError("Sandbox runtime could not be started") from exc
    finally:
        if process is not None and process.poll() is None:
            _terminate_process_group(process)
        _terminate_container(docker_executable, cid_file)
        if process is not None:
            for stream in (process.stdout, process.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
        cid_directory.cleanup()
    stdout = bytes(stdout_buffer).decode("utf-8", errors="replace")
    stderr = bytes(stderr_buffer).decode("utf-8", errors="replace")
    return SandboxResult(
        exit_code=process.returncode if process is not None else -1,
        stdout=stdout,
        stderr=stderr,
        duration_seconds=max(0.0, time.monotonic() - started),
    )
