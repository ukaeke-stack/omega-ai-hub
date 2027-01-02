# Worker lease persistence — implementation boundary

This document describes the current SQLite lease primitives in `app/worker_leases.py`. The schema initializer is called during application startup after the parent installation-job tables are created. Lease operations remain persistence/service primitives only; they are not exposed as an HTTP worker API and are not invoked automatically by the installation queue.

## Implemented

- A separate `worker_leases` record per installation job, with state, provisioned worker ID, SHA-256 token digest, monotonic generation, attempt count, retry limit, expiry, cancellation intent, and update timestamp.
- `BEGIN IMMEDIATE` around claim, heartbeat, transition, and cancellation operations to serialize competing SQLite claimers.
- Claim eligibility checks that the job's exact referenced review is still the latest decision for the same repository/revision and remains approved.
- Claim result carries the pinned vault snapshot copied from the installation-job audit event.
- Lease token is returned only to the caller; only its digest is persisted.
- Worker identity, token digest, expiry, and generation are checked for heartbeat/state transitions. A reclaimed lease increments generation and invalidates the previous holder.
- Bounded retries after lease expiry; attempts beyond the configured limit become terminal failures. The retry limit is fixed on the first claim and cannot be raised by a later reclaim request.
- Cooperative cancellation request and worker acknowledgement are distinct. A cancellation request is not falsely reported as a stopped worker.
- Append-only worker lease event table with database triggers preventing event updates/deletes.

## Not implemented / not production-ready

- No HTTP claim, heartbeat, progress, completion, or cancellation endpoints.
- No worker identity provisioning, certificate validation, mTLS, workload identity, or token issuance endpoint. Callers must authenticate worker identity outside this module.
- No versioned schema migration yet. Startup currently creates the SQLite lease tables after the base installation-job tables; this is not a managed upgrade path for an existing production database.
- No worker process, build adapter, sandbox, artifact scanner, SBOM, signed attestation, or artifact promotion.
- Review revocation is integrated into the same database transaction as the immutable review decision: queued jobs are cancelled; active leases receive `cancellation_requested=1` and an append-only lease event. The worker must still acknowledge cooperative stop; revocation does not claim process termination.
- No PostgreSQL adapter. SQLite's database-wide write serialization is a single-node prototype, not the intended multi-worker deployment architecture.

## Required next gates

1. Add a versioned database migration and call it from controlled startup.
2. Preserve and extend the review-revocation integration with concurrency tests; active workers must acknowledge cancellation and independently terminate their process.
3. Add a separately authenticated worker API; never reuse the administrator key as worker identity.
4. Move lease storage to PostgreSQL before running multiple worker hosts; test concurrent claims and lease fencing under real parallel transactions.
5. Deploy disposable isolated workers with no host mounts or Docker socket, non-root execution, default-deny egress, cloud metadata blocking, resource quotas, and no persistent secrets.
6. Only then enable execution and test full lifecycle, retries, cancellation, cleanup, and artifact attestation end-to-end.

**Current status:** lease persistence primitives are initialized after the parent installation-job schema. Review revocation now fences active leases and records cancellation intent atomically; a regression test verifies that heartbeat is rejected and explicit cancellation acknowledgement clears the lease. The application still does not expose a worker HTTP API, authenticate worker transport, claim jobs automatically, or execute installation jobs.
