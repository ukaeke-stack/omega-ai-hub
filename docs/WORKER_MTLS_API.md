# Dedicated mTLS worker API

The worker API is a separate FastAPI application served by
`python -m worker.run_mtls_api`. Its Uvicorn HTTP protocol reads the actual
TLS peer certificate from the TLS transport and adds it to the ASGI TLS
extension. The server requires `ssl.CERT_REQUIRED` against the configured
OMEGA worker CA. No identity header is accepted.

Endpoints:
- `GET /v1/identity`: authenticated worker identity and certificate metadata.
- `POST /v1/certificates/renew`: rotate a worker certificate using an authenticated mTLS session and locally generated CSR. The new key remains on the worker; certificate validity is capped at 15 minutes.
- `POST /v1/certificates/activate`: confirm the worker is using the new certificate and revoke superseded active certificates.
- `POST /v1/jobs/claim`: claim an approved job only for the worker's registered
  `public-web-github-read` capability and exact OMEGA Agent Reach vault.
- `POST /v1/jobs/{id}/archive`: retrieve the immutable gzip archive after lease authorization; response digest header is checked by the worker.
- `POST /v1/jobs/{id}/heartbeat`: extend the current lease.
- `POST /v1/jobs/{id}/transition`: advance or terminate a lease state.
- `POST /v1/jobs/{id}/cancel-ack`: acknowledge a pending cancellation.

Required environment:
- `OMEGA_MTLS_SERVER_CERT_FILE`: HTTPS server certificate.
- `OMEGA_MTLS_SERVER_KEY_FILE`: HTTPS server private key.
- `OMEGA_WORKER_CA_CERT_FILE`: OMEGA CA used to verify worker client certs.
- `OMEGA_WORKER_CA_PRIVATE_KEY_FILE`: owner-only CA signing key used only for short-lived worker certificate renewal.
- `OMEGA_WORKER_SIGNING_PRIVATE_KEY_FILE`: owner-only Ed25519 key used to re-sign each claim attempt.
- `OMEGA_WORKER_SIGNING_KEY_ID`: key ID that matches the worker's pinned public key.
- `OMEGA_HUB_DB`: same migrated SQLite database as the control plane.
- `OMEGA_WORKER_POOL`: expected worker pool (defaults to `ci-ephemeral`).

Worker runner environment:
- `OMEGA_WORKER_API_URL`: HTTPS endpoint matching the worker API certificate SAN.
- `OMEGA_WORKER_CLIENT_IDENTITY_DIR`: private worker identity-generation directory.
- `OMEGA_WORKER_SERVER_CA_FILE`: CA certificate used to verify the API server.
- `OMEGA_WORKER_SIGNING_PUBLIC_KEY_FILE`: pinned Ed25519 public key for job verification.
- `OMEGA_WORKER_SIGNING_KEY_ID`: expected signer key ID.
- `OMEGA_WORKER_REPLAY_DB`: owner-only local replay ledger path.
- `OMEGA_SANDBOX_IMAGE`: immutable local image ID (`sha256:<64 hex>`) or repository digest.
- `OMEGA_WORKER_POLL_INTERVAL_SECONDS` and `OMEGA_WORKER_ERROR_BACKOFF_SECONDS`: bounded polling and retry delays.

Initial single-host provisioning is performed with
`python scripts/worker/bootstrap_single_host.py --worker-api-hostname <DNS-or-IP>`.
The worker image is built separately with the digest-pinned script documented
in `deploy/systemd/README.md`.

The API refuses to start serving a valid worker request if the database is not
at the latest migration version, if no client certificate is presented, or if
the peer is not registered and active. Uvicorn's built-in TLS verification is
mandatory; the custom protocol only forwards the verified certificate to the
application for fingerprint/identity/revocation checks.

The claim response includes a freshly signed, attempt-specific job envelope,
the pinned vault metadata, and the archive SHA-256. The archive endpoint returns
the immutable stored compressed bytes only after re-validating the current
worker identity and lease token/generation. The worker verifies the signature,
archive digest, source manifest, exact source commit and file hashes before
starting the fixed offline AST-validation entrypoint.

The worker rotates its client key/certificate before the five-minute renewal window using an authenticated CSR. The private key is generated and stored locally; a new identity generation is switched atomically. The CA signing key remains only on the control-plane host. Initial certificate bootstrap is still an operator-controlled provisioning step.

The runner requires a preloaded digest-pinned sandbox image and a disposable
Linux Docker host. The runner is implemented and covered by CI, but no
production worker host or credentials are provisioned in this repository.
SQLite is single-node only; this API must not be scaled horizontally against
SQLite. The API and worker must share the same durable local database on one
host. A multi-host deployment requires a PostgreSQL-backed implementation
before scaling.
