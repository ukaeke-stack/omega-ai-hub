# Single-host systemd deployment

These units are deployment templates, not an activated service. They assume a
dedicated Linux host with a local persistent filesystem, Docker Engine, and a
Python virtual environment at `/opt/omega-ai-hub/.venv`.

## Service boundaries

- `omega-hub-api.service`: public control-plane API, bound to loopback behind
  Caddy or another HTTPS reverse proxy. A Caddy example is provided in
  `deploy/caddy/Caddyfile.example`; Caddy manages the public TLS certificate.
- `omega-worker-api.service`: private worker control API with mandatory mTLS.
  Expose its TCP port only to the dedicated worker host through a firewall.
- `omega-worker.service`: long-polling worker. It needs Docker daemon access
  to start the restricted child sandbox. Membership in the Docker group is
  effectively root-equivalent; run it only on a disposable, dedicated worker
  host. The child sandbox receives no Docker socket, host mounts or network.

## Required host preparation

1. Use a dedicated Linux host, not a shared application host. Keep the control
   plane and worker on the same host only for a single-node SQLite deployment.
2. Install Docker Engine. Build the sandbox image from the pinned Python
   base image using `PYTHON_BASE_IMAGE=python:3.12-slim@sha256:<digest> bash
   scripts/worker/build_sandbox_image.sh`. Set the emitted
   `OMEGA_SANDBOX_IMAGE=sha256:<image-id>` in `worker.env`. The worker uses
   `--pull=never`; it cannot download or change images while processing a job.
3. Install the repository into `/opt/omega-ai-hub` and create a virtual
   environment with the pinned, reviewed dependency set.
4. Create users `omega-hub` and `omega-worker`. Add only the worker user to
   the Docker group. The worker must not run as root.
5. Create `/var/lib/omega-hub` owned by `omega-hub` mode 0700 and
   `/var/lib/omega-worker` owned by `omega-worker` mode 0700.
6. Prepare the database, PKI and worker identity directories as described above.
7. Run the one-time bootstrap as root:
   `python scripts/worker/bootstrap_single_host.py --worker-api-hostname <DNS-or-IP>`.
   It creates the OMEGA CA, server/client certificates, Ed25519 job-signing
   pair, initial worker identity generation and registry records. It refuses
   to overwrite existing PKI or worker identity material. Keep the CA private
   key and job-signing private key owner-only (0600).
8. Create root-owned environment files under `/etc/omega-hub`, mode 0600.
   Copy the examples and set the actual host name, database path, admin key,
   pool and pinned sandbox image digest.
   Set `OMEGA_HUB_DB=/var/lib/omega-hub/omega_hub.db` for both API services.
   The worker replay database must be `/var/lib/omega-worker/replay.db`.
9. Install the three unit files under `/etc/systemd/system`, run
   `systemctl daemon-reload`, then enable and start the services in order:
   hub API, worker API, worker.
10. Configure the public DNS A/AAAA records and Caddy environment values,
    install the Caddy example as `/etc/caddy/Caddyfile`, and start Caddy.
    Expose TCP 443 publicly. Restrict TCP 8443 to the worker host only; never
    expose the mTLS worker API to the public internet.
11. Confirm readiness, mTLS peer authentication, job claim/archive delivery,
    heartbeat, cancellation, settlement and audit events before enabling any
    additional capability pack.

## Environment variables

The exact variables are documented in `docs/WORKER_MTLS_API.md` and the
worker runner module. At minimum:

- `hub.env`: `OMEGA_HUB_DB`, `OMEGA_HUB_ENV=production`,
  `OMEGA_HUB_ADMIN_API_KEY`.
- `worker-api.env`: `OMEGA_HUB_DB`, `OMEGA_MTLS_SERVER_CERT_FILE`,
  `OMEGA_MTLS_SERVER_KEY_FILE`, `OMEGA_WORKER_CA_CERT_FILE`, `OMEGA_WORKER_CA_PRIVATE_KEY_FILE`,
  `OMEGA_WORKER_SIGNING_PRIVATE_KEY_FILE`,
  `OMEGA_WORKER_SIGNING_KEY_ID`, `OMEGA_WORKER_API_HOST`,
  `OMEGA_WORKER_API_PORT`, `OMEGA_WORKER_POOL`.
- `worker.env`: `OMEGA_WORKER_API_URL`, `OMEGA_WORKER_CLIENT_IDENTITY_DIR`, `OMEGA_WORKER_SERVER_CA_FILE`,
  `OMEGA_WORKER_SIGNING_PUBLIC_KEY_FILE`,
  `OMEGA_WORKER_SIGNING_KEY_ID`, `OMEGA_WORKER_REPLAY_DB`,
  `OMEGA_SANDBOX_IMAGE`, `OMEGA_WORKER_INSTALL_ROOT`,
  `OMEGA_WORKER_POLL_INTERVAL_SECONDS`,
  `OMEGA_WORKER_ERROR_BACKOFF_SECONDS`.

The initial worker certificate must be provisioned with a current-generation
symlink under `/var/lib/omega-worker/identity/current`. The worker generates
replacement private keys locally and rotates its certificate through the
mTLS renewal endpoint before expiry. After successful offline validation, the
worker persists the exact 12-file OMEGA-reviewed public-read source closure
under `installed-packs/<vault-commit>/`; its manifest remains inactive, with
no third-party dependencies, provider calls or credentials loaded.

The hub and worker must use the same signing key ID and corresponding
Ed25519 key pair. The worker API signs a fresh job ID for each lease attempt.

## Hard limitations

- This is a single-host SQLite deployment template, not a multi-host design.
- SQLite must remain on a local filesystem; do not share it over NFS.
- The worker's Docker-group membership is host-administrator-equivalent.
  Host isolation, firewall policy, image provenance and backups remain
  operator responsibilities.
- No service is deployed or started by committing these files. Production
  operation still requires a user-controlled host, certificates, keys,
  firewall rules and explicit deployment approval.
- Do not enable arbitrary URLs, browser sessions, credentials or other packs.
