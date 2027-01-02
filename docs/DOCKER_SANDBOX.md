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
- argv execution without a shell;
- bounded stdout/stderr capture (1 MiB per stream);
- process-group termination on timeout, output overflow or lease failure; and
- Docker daemon container removal through a private `--cidfile` after abnormal exit.

This module is not itself a sandbox host or worker service. The worker host
must be a disposable, patched Linux machine whose Docker daemon is trusted.
Docker daemon access is effectively host-level authority and must remain
outside the untrusted container. The host must additionally enforce outbound
network policy; the container's `--network=none` is intentionally stricter
for this initial pack. No package installation or arbitrary internet access is
permitted during the untrusted execution phase.

The caller must verify the signed job, source archive and snapshot manifest
before invoking this module. The image must be built and reviewed separately,
then configured by immutable digest. `worker/run_worker.py` is wired to the mTLS worker control API. It claims one
signed job, downloads the exact stored archive, verifies the signature and
snapshot manifest, and runs only the fixed offline Python AST-validation
entrypoint for the initial Agent Reach pack. A lease heartbeat runs before and
during the sandbox; cancellation or approval revocation terminates the
container and is acknowledged through the control API.

This is implemented but not deployed or activated. The server and worker
certificates, signing keys, immutable Python sandbox image, persistent
single-node database and disposable Linux Docker host must be provisioned
before a job can run.
