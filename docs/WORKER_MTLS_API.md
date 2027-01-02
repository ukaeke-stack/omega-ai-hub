# Dedicated mTLS worker API

The worker API is a separate FastAPI application served by
`python -m worker.run_mtls_api`. Its Uvicorn HTTP protocol reads the actual
TLS peer certificate from the TLS transport and adds it to the ASGI TLS
extension. The server requires `ssl.CERT_REQUIRED` against the configured
OMEGA worker CA. No identity header is accepted.

Endpoints:
- `GET /v1/identity`: authenticated worker identity and certificate metadata.
- `POST /v1/jobs/claim`: claim an approved job only for the worker's registered
  `public-web-github-read` capability and exact OMEGA Agent Reach vault.
- `POST /v1/jobs/{id}/heartbeat`: extend the current lease.
- `POST /v1/jobs/{id}/transition`: advance or terminate a lease state.
- `POST /v1/jobs/{id}/cancel-ack`: acknowledge a pending cancellation.

Required environment:
- `OMEGA_MTLS_SERVER_CERT_FILE`: HTTPS server certificate.
- `OMEGA_MTLS_SERVER_KEY_FILE`: HTTPS server private key.
- `OMEGA_WORKER_CA_CERT_FILE`: OMEGA CA used to verify worker client certs.
- `OMEGA_WORKER_SIGNING_PRIVATE_KEY_FILE`: owner-only Ed25519 key used to re-sign each claim attempt.
- `OMEGA_WORKER_SIGNING_KEY_ID`: key ID that matches the worker's pinned public key.
- `OMEGA_HUB_DB`: same migrated SQLite database as the control plane.
- `OMEGA_WORKER_POOL`: expected worker pool (defaults to `ci-ephemeral`).

The API refuses to start serving a valid worker request if the database is not
at the latest migration version, if no client certificate is presented, or if
the peer is not registered and active. Uvicorn's built-in TLS verification is
mandatory; the custom protocol only forwards the verified certificate to the
application for fingerprint/identity/revocation checks.

The claim response currently transports approved vault snapshot metadata and
lease credentials, not the signed job envelope or compressed source archive.
The worker execution path therefore remains incomplete until signed job
delivery and archive retrieval are wired. SQLite is single-node only; this API
must not be scaled horizontally against SQLite.
