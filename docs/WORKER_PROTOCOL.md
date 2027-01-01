# Isolated worker protocol (design contract)

**Status:** specification only. The Hub currently queues installation requests; it does not claim, dispatch, build, install, scan, or run source code. Do not deploy a worker against this document until the protocol has been implemented and independently security-reviewed.

## Trust model

The API/control plane is trusted only to issue policy-checked jobs. Every repository, package, build script, model, archive, and build output is untrusted. Workers are disposable and must not share a host, filesystem, container socket, database credential, or cloud identity with the API.

The worker obtains jobs only from the Hub's authenticated queue interface. It must never accept a user-supplied repository URL, arbitrary shell command, image name, callback URL, or artifact destination as authority to execute work.

## Immutable job envelope

The normative JSON Schema is [worker-job-v1.schema.json](../worker/worker-job-v1.schema.json).

The control plane constructs the envelope from persisted records: repository ID and exact reviewed commit; latest approval decision for that commit; verified OMEGA vault repository, exact vault commit and source archive SHA-256; digest of the reviewed installation plan; fixed adapter allowlist; bounded resource limits; default-deny egress; mandatory credential-free test and sandbox invariants.

The worker independently verifies vault owner, repository identity, commit, and archive digest before unpacking. It must not fall back to upstream if the OMEGA copy is unavailable. A changed review decision or mismatched source/vault digest invalidates the job.

## Authentication, leases, and replay protection

1. Worker identity is provisioned out-of-band and authenticated with mutually authenticated TLS or a short-lived workload identity. A shared static worker key is not acceptable.
2. Claim is an atomic compare-and-set from queued to claimed; only one worker can win.
3. The Hub issues a random, high-entropy lease token once. Persist only a cryptographic hash; return the raw token only over the authenticated channel and never log it.
4. Every heartbeat and state update requires lease token, worker identity, job ID, and current lease generation. Compare hashes in constant time.
5. Lease expiry prevents further writes from the old worker. Requeue is allowed only after generation increments, invalidating stale workers.
6. Lease renewal has a bounded maximum duration and heartbeat interval. Repeated expiry is capped; after the retry budget, the job fails and requires review.
7. Worker callbacks are idempotent and monotonic. Duplicate or out-of-order events are rejected; terminal states cannot be reopened.

## State machine

queued -> claimed -> building -> scanning -> testing -> succeeded

Any non-terminal state may move to failed or cancelled under explicit rules. A later review revocation cancels a queued job and requests termination of an active worker. It must not silently mark a running job cancelled until termination is confirmed. succeeded is terminal and means the artifact passed every required scan and conformance test; it does not itself publish a capability.

A worker may report progress only within the state it owns. The Hub validates transitions and timestamps. The immutable event ledger remains authoritative; a mutable current-state projection is only a query optimisation.

## Sandbox requirements

- One ephemeral VM or equivalent strong isolation boundary per job; containers alone are not assumed to safely isolate hostile code.
- Non-root UID, read-only source mount, separate bounded scratch/output volumes, no host mounts, no Docker/container runtime socket, no host PID/network namespace.
- No cloud metadata route, control-plane network route, database access, or access to another job.
- Default-deny outbound network. Dependency downloads require a pre-approved, content-addressed mirror/proxy; no arbitrary egress.
- Drop Linux capabilities; enable seccomp and mandatory access controls; apply CPU, memory, disk, PID, file descriptor, GPU, concurrency, and wall-clock quotas.
- Do not inject user secrets, production credentials, or paid provider keys. The free/self-hosted acceptance test runs with credentials absent and egress denied.
- Destroy worker and scratch volumes after evidence and approved artifacts have been transferred to quarantine storage.

## Build, scan, and attestation

The worker consumes only the vault snapshot and a reviewed adapter plan. It resolves dependencies in a controlled mirror, records exact versions and hashes, and produces an SBOM. Before success:

- source and dependency secret scan completes;
- dependency and container vulnerability scans complete with policy thresholds;
- generated artifact and model assets are hashed and license/provenance checked;
- credential-free conformance and health tests pass;
- artifact digest, SBOM digest, scanner versions/results, test evidence, resource usage, and source/vault provenance are recorded;
- a separate attestation service signs the evidence using a key unavailable to the worker.

The worker must not sign its own success claim. Missing evidence, scanner errors, unknown licences, unpinned downloads, or unapproved egress fail closed.

## Cancellation and revocation

The Hub records cancellation intent and sends a bounded termination request. Worker termination is confirmed by the runtime supervisor, not by the workload itself. A worker that loses its lease must stop, discard uncommitted output, and reject subsequent state changes. Review revocation, operator disable, lease expiry, and policy change are distinct audit events.

## Artifact and capability publication

Artifacts enter quarantine under content-addressed names. A separate promotion step verifies the signed attestation, confirms approval is still valid and the vault snapshot remains verified, and checks capability contract tests. Only then may an administrator approve publication. Build success never auto-publishes or auto-enables a capability.

## Implementation gates

Before enabling workers, implement and test:
1. PostgreSQL-backed transactional claim/lease tables and schema migrations.
2. Worker identity registration, rotation, revocation, and mTLS.
3. Atomic claim, hashed lease tokens, generation fencing, heartbeat, bounded retries.
4. Monotonic state transition validation and immutable event records.
5. Cancellation/review-revocation propagation and supervisor-confirmed termination.
6. Ephemeral VM isolation, default-deny egress, quotas, and cleanup.
7. Quarantined artifact storage, scanners, SBOM, signed attestations, and promotion review.
8. Concurrency, replay, stale-lease, revocation, malicious-source, and failure-injection tests.

Until all gates pass, the existing installation endpoint remains queue-only.