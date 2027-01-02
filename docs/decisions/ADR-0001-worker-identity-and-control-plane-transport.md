# ADR-0001: Worker identity and control-plane transport

- **Status:** Accepted design; implementation not yet enabled
- **Date:** 2027-01-02
- **Scope:** OMEGA AI HUB installation/build workers
- **Decision owners:** OMEGA project owner

## Context

The repository currently has two separate foundations:

1. `app.worker_leases` implements SQLite lease ownership using a caller-supplied `worker_id`, a one-time random lease token (only its SHA-256 digest is stored), and a monotonically increasing generation.
2. `worker.job_authentication`, `worker.trusted_keyring`, and `worker.job_pipeline` authenticate a control-plane-signed job and safely stage its source archive. They do not authenticate the worker's network connection.

The lease module explicitly requires callers to authenticate worker identity out-of-band. It is not exposed as a worker HTTP API. Accepting a worker ID string as proof of identity would permit impersonation if an HTTP route simply forwarded an untrusted request field.

The project has no production worker endpoint, persistent worker identity registry, certificate authority, durable cross-host replay store, enforced sandbox, or VM-level egress firewall. GitHub Actions runners are ephemeral CI environments, not an automatically approved production worker pool.

## Decision

Use **mutual TLS (mTLS) with short-lived, individually provisioned worker certificates** as the primary worker-to-control-plane transport identity. Do not treat a body/header `worker_id`, lease token, job signature, or network source IP as worker identity.

### Certificate profile

- Each worker receives a unique immutable worker ID.
- The control plane trusts only a dedicated OMEGA worker CA, separate from public web PKI and all user/API credentials.
- The worker certificate carries one canonical URI SAN: `spiffe://omega-ai-hub/worker/<worker-id>`.
- The server derives the worker ID only from the validated certificate SAN; caller-supplied identity fields must match it or be rejected.
- Certificates are short-lived (target maximum lifetime: 15 minutes), time-bounded, individually revocable, and restricted to client authentication.
- Private keys are generated on the worker and never transmitted. Prefer in-memory or protected ephemeral storage; never bake keys into images, source archives, CI artifacts, or Git.
- The control plane validates the full chain, dedicated CA, SAN syntax, validity window, key usage, and revocation state on every new TLS connection. TLS 1.3 is preferred; TLS 1.2 is allowed only where required with a modern restricted cipher profile.
- Reverse proxies must preserve verified client-certificate identity through a protected internal channel. Never trust arbitrary client-supplied certificate headers or forwarded identity headers.

### GitHub Actions bootstrap

If GitHub Actions is used for a future ephemeral worker identity, use GitHub OIDC federation to exchange a narrowly scoped GitHub-issued identity token for a short-lived OMEGA worker certificate. The issuer must validate signature, issuer, audience, expiry, repository owner/name, exact repository, immutable workflow identity, ref/branch policy, event type, and run identity. Restrict issuance to the intended repository and protected workflow/ref. Do not store a long-lived worker private key or cloud credential in GitHub secrets.

OIDC federation proves the identity of the GitHub workflow context; it does **not** make a hosted runner a strong sandbox for hostile build code. The runner must not receive production secrets or unrestricted capabilities. Any execution of untrusted source still requires a separately enforced disposable isolation boundary.

### Request and lease authorization

- Authenticate the TLS peer before parsing or acting on worker identity.
- Authorize the certificate identity against an OMEGA worker registry: active status, permitted worker pool, allowed capability packs, and policy version.
- Bind every lease to the authenticated worker ID, a random one-time lease token, a monotonic lease generation, and a short expiry.
- Keep the raw lease token visible only to the claiming worker once. Store only a keyed digest (prefer HMAC with a dedicated server-side key) rather than a plain digest in a production database.
- Require the mTLS identity and lease ownership proof on heartbeat, state transition, result submission, and cancellation acknowledgement.
- Enforce request size limits, strict schemas, rate limits, bounded timeouts, and idempotency/replay controls.
- Do not allow workers to choose job IDs, source revisions, vault destinations, egress rules, image digests, or capability scopes.
- Use a durable transactional database for multi-host production. The current SQLite implementation is a single-process development primitive and must not be treated as a distributed lease service.

## Required implementation sequence

1. Create a worker registry and key/certificate lifecycle with explicit provisioning, rotation, revocation, and audit.
2. Add an mTLS-only worker API behind a production configuration gate. The API must derive identity from the verified TLS peer, never from a request field.
3. Add durable worker lease and replay storage, transactionally bound to the authenticated worker identity and generation.
4. Add authenticated job retrieval and signed-job delivery; keep the existing signed job verification and source preparation pipeline as separate fail-closed stages.
5. Implement worker heartbeat, state, cancellation, and result endpoints with strict request/response schemas and append-only audit events.
6. Provision a disposable microVM or equivalent strong isolation boundary with no host mounts, no Docker socket, non-root execution, no metadata access, bounded resources, and an independently enforced deny-by-default egress firewall.
7. Test identity spoofing, invalid/expired/revoked certificates, certificate substitution, replay, stale leases, cross-worker access, cancellation races, database concurrency, network policy, sandbox escape boundaries, and worker teardown.
8. Only after independent security review and passing enforcement tests may an administrator approve a limited capability for execution.

## Explicit non-goals and current restrictions

This ADR does not implement mTLS, create a CA, issue certificates, add an HTTP worker API, provision infrastructure, or enable any capability. It does not approve execution on GitHub-hosted runners. It does not authorize paid infrastructure or the Sprites service.

Until the sequence above is implemented and verified:

- Worker lease functions remain internal primitives, not remotely callable endpoints.
- Agent Reach and every capability pack remain disabled.
- No untrusted source code is executed.
- No production credentials, browser sessions, or host filesystem access are provided to workers.
- The PR remains draft and unmerged pending owner approval.

## Acceptance criteria

The transport is not complete merely because an HTTPS endpoint exists. Completion requires proof that an unregistered, expired, revoked, wrong-pool, or impersonated worker cannot claim, heartbeat, transition, cancel, or submit results; that replayed requests are rejected; and that the API cannot be reached without the dedicated worker identity channel. The sandbox and egress controls must be tested independently of application-level flags.
