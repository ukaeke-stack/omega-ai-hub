# OMEGA single-job worker runner

Run one job with `python -m worker.run_worker`. The worker connects to the
dedicated mTLS control API, confirms its registered capability, claims one
job, receives the signed envelope and exact compressed archive, verifies the
archive digest, verifies the Ed25519 job signature and contract, consumes the
local replay record, extracts and verifies the frozen source manifest, then
runs the signed offline AST-validation entrypoint in the Docker sandbox.

Required configuration:
- `OMEGA_WORKER_API_URL`: HTTPS worker API URL.
- `OMEGA_WORKER_CLIENT_CERT_FILE` and `OMEGA_WORKER_CLIENT_KEY_FILE`: worker mTLS identity.
- `OMEGA_WORKER_SERVER_CA_FILE`: CA that verifies the API server certificate.
- `OMEGA_WORKER_SIGNING_PUBLIC_KEY_FILE` and `OMEGA_WORKER_SIGNING_KEY_ID`: control-plane Ed25519 verification key.
- `OMEGA_WORKER_REPLAY_DB`: persistent local replay ledger.
- `OMEGA_SANDBOX_IMAGE`: immutable image reference containing Python, pinned by SHA-256 digest.

The runner processes at most one job per invocation. It does not execute
arbitrary repository setup scripts, install third-party dependencies, use
provider credentials, or enable sandbox networking. The initial job performs
offline Python AST validation only. Docker must be available on the worker host;
the Docker daemon is trusted host infrastructure and is never mounted into the
untrusted container. The worker must be a disposable, patched Linux machine.

This is the first operational worker path, not a general arbitrary-code build
system. Browser, social, video, model-serving and network-enabled packs remain
disabled. The control plane uses SQLite and is single-node only.
