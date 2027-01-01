# Roadmap

## Milestone 0 — Repository foundation

- [x] Establish independent public repository and product boundary.
- [x] Add initial API scaffold, persistent candidate registry, capability records, and audit events.
- [x] Document architecture, lifecycle, and security constraints.
- [x] Add automated tests and CI checks (execution status must be confirmed in GitHub Actions).
- [ ] Add database migrations and PostgreSQL adapter.

## Milestone 1 — Repository intelligence

- [x] Add first read-only GitHub metadata search and repository inspection endpoints.
- [ ] Generalize Git provider abstraction and add deeper repository metadata ingestion.
- [x] Resolve and record immutable source commit SHAs during read-only repository analysis; capture manifest blob SHAs as evidence.
- [x] Detect common runtime manifest hints from the repository root without executing code.
- [x] Parse a bounded set of supported root dependency manifests in a read-only stage (direct dependency hints only; no transitive graph resolution).
- [x] Add a transparent metadata-only maintenance screen with timestamped factors, explicit unknowns, and stated limitations.
- [x] Add conservative free/self-hosted policy screening for license metadata and explicit mandatory paid API/account requirements in bounded README evidence.
- [ ] Add compatibility scoring only after runtime requirements and test evidence are available.
- [ ] Dependency and container vulnerability scanning.
- [x] Append-only review decision history tied to verified full GitHub commit SHAs.
- [ ] Multi-reviewer quorum, separation of duties, and revision-change invalidation.

Acceptance: a candidate can be inspected reproducibly and receives a report with evidence; no code execution is needed for inspection.

## Milestone 2 — Safe installation pipeline

- [x] Implement the vault catalog, credential preflight, guarded standalone-copy workflow, and snapshot provenance recording; actual source copies remain pending.
- [x] Enforce a verified, exact-revision OMEGA vault snapshot as a mandatory installation-queue gate.
- [ ] Complete and independently verify every approved source snapshot.
- [ ] Create standalone OMEGA-controlled repository copies pinned to exact upstream commits; never rely on upstream forks or auto-sync.
- [ ] Preserve licence text/notices, provenance, source-tree integrity hashes, lockfiles, submodule/LFS evidence, and permitted model/data assets.
- [ ] Verify the copy is complete and independent; build/install only from the pinned OMEGA vault revision.
- [ ] Block copying when redistribution rights are missing or restrictive; record legal-review exceptions explicitly.


- [x] Persistent installation-job queue records gated by the latest approval for the exact immutable source revision (queue only; no worker execution).
- [x] Cancel queued jobs atomically when a later reject/request-changes decision is recorded for that exact source revision.
- [x] Add a pinned, non-executable installation preflight that maps supported root manifests to explicit runtime-adapter plans (planning only; no installation execution).
- [x] Specify the immutable worker job envelope, trust boundaries, lease/replay controls, sandbox invariants, and artifact attestation gates (design only; no worker execution).
- [x] Add tested pure worker state-transition, random lease-token hashing, and lease-generation fencing primitives (not yet wired to persistence or worker endpoints).
- [ ] Implement transactional worker lease persistence and authenticated claim/heartbeat APIs.
- [ ] Implement disposable isolated build workers.
- [ ] Enforce the free/self-hosted policy again inside the installer using resolved dependency, model-weight, and runtime evidence; README screening alone is insufficient.
- [ ] Resource quotas and default-deny network policy.
- [ ] Artifact scanning, digest pinning, provenance attestation.
- [ ] Approval gate before deployment.
- [ ] Failure cleanup and rollback.

Acceptance: a malicious or failed candidate cannot access the control plane, other jobs, or persistent secrets.

## Milestone 3 — Capability runtime

- [ ] Standard capability manifest and JSON schemas.
- [ ] Container/remote runtime adapter.
- [ ] Health checks and conformance tests.
- [ ] Per-capability permissions and resource budgets.
- [ ] Execution records, metrics, cancellation, and disable controls.

Acceptance: only validated and enabled capabilities can execute; each invocation is attributable and bounded.

## Milestone 4 — API and MCP gateway

- [ ] Authentication and role-based authorization.
- [ ] Versioned capability discovery and invocation API.
- [ ] MCP server exposing only authorized, validated capabilities.
- [ ] Consumer registration and scoped credentials.
- [ ] Rate limits, audit, and revocation.

Acceptance: OMEGA AUTONOMOUS can discover and invoke a test capability through scoped credentials without gaining infrastructure administration access.

## Milestone 5 — Operations and scale

- [ ] PostgreSQL, object storage, backups, restore drills.
- [ ] Admin dashboard and operational health views.
- [ ] Model catalog and external provider configuration.
- [ ] Remote GPU worker pools and cost controls.
- [ ] Signed updates, staged rollout, rollback, and retention controls.

Acceptance: platform health, costs, failures, and capability provenance are observable and manageable.

## Explicitly out of scope

- Bypassing CAPTCHA, MFA, paywalls, or access controls.
- Claiming every public repository is installable or safe.
- Treating a model card or README as proof that a model is running.
- Automatically spending money or provisioning expensive resources without configured limits and approval.
