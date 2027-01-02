"""Exercise the real Docker sandbox boundary in CI using the built API image."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from worker.docker_sandbox import run_docker_sandbox


def main() -> None:
    image = os.environ.get("OMEGA_SANDBOX_IMAGE", "")
    if not image.startswith("sha256:") or len(image) != 71:
        raise SystemExit("OMEGA_SANDBOX_IMAGE must be the immutable local image ID")
    with tempfile.TemporaryDirectory(prefix="omega-sandbox-smoke-") as directory:
        root = Path(directory)
        marker = root / "source.txt"
        marker.write_text("read-only source", encoding="utf-8")
        os.chmod(root, 0o755)
        os.chmod(marker, 0o644)
        code = r"""
import os, socket, sys
assert os.geteuid() == 65532, os.geteuid()
assert open('/workspace/source.txt', encoding='utf-8').read() == 'read-only source'
try:
    open('/workspace/should-not-write', 'w').write('bad')
except OSError:
    pass
else:
    raise SystemExit('workspace mount is writable')
try:
    open('/omega-root-write-test', 'w').write('bad')
except OSError:
    pass
else:
    raise SystemExit('container root filesystem is writable')
with open('/tmp/omega-sandbox-tmp-test', 'w', encoding='utf-8') as stream:
    stream.write('tmpfs-ok')
try:
    socket.create_connection(('1.1.1.1', 443), timeout=0.5)
except OSError:
    pass
else:
    raise SystemExit('sandbox unexpectedly has network access')
print('sandbox-boundary-ok')
"""
        result = run_docker_sandbox(
            root,
            ["python", "-S", "-c", code],
            image=image,
            timeout_seconds=30,
            memory_limit="512m",
            cpu_limit="1.0",
            pids_limit=64,
        )
        if result.exit_code != 0 or "sandbox-boundary-ok" not in result.stdout:
            raise SystemExit(
                f"Real Docker sandbox smoke test failed: exit={result.exit_code}; "
                f"stdout={result.stdout!r}; stderr={result.stderr!r}"
            )
        if (root / "should-not-write").exists():
            raise SystemExit("Sandbox modified the read-only source directory")
        print("Real Docker sandbox boundary verified: non-root, read-only, no network, bounded tmpfs.")


if __name__ == "__main__":
    main()
