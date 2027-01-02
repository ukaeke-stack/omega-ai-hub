# Docker sandbox execution boundary

`worker/docker_sandbox.py` supplies a constrained Docker invocation for a
trusted worker host. It pins the runtime image by digest and runs the source
workload with:

- no network namespace connectivity;
- read-only root filesystem and read-only source bind mount;
- no Linux capabilities and no-new-privileges;
- non-root UID/GID 65532;
- bounded memory, CPU, process count and wall-clock time;
- a small no-exec, no-suid, no-device temporary filesystem;
- no environment secrets, host mounts, Docker socket, or inherited host
  environment; and
- argv execution without a shell.

This module is not itself a sandbox host or worker service. The worker host
must be a disposable, patched Linux machine whose Docker daemon is trusted.
Docker daemon access is effectively host-level authority and must remain
outside the untrusted container. The host must additionally enforce outbound
network policy; the container's `--network=none` is intentionally stricter
for this initial pack. No package installation or arbitrary internet access is
permitted during the untrusted execution phase.

The caller must verify the signed job, source archive and snapshot manifest
before invoking this module. The image must be built and reviewed separately,
then configured by immutable digest. The current API does not wire this runner
to a network route or enable production job execution.
