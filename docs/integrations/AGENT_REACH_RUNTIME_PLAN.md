# Agent Reach — controlled runtime integration plan

**Status:** staged implementation plan; no runtime package has been installed or executed. The full declared-dependency candidate resolver passed in run [53211771683](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53211771683), but its locks are not approved.
**Frozen source:** `ukaeke-stack/omega-vault-agent-reach`
**Source commit:** `6b0b283ef90c6078ba1e49d84bfd8b1b24b05722`
**Source tree:** `2992f3cac1331e6dee02687ae044d7ba19f6e0a0`
**Package version:** `1.6.3`

## Decision and scope

Proceed toward a credential-free, disposable-worker proof of concept. The first capability target is public web search and public GitHub repository/issue/PR reading through OMEGA's capability gateway. This is not approval for broad production deployment, logged-in channels, browser sessions, or unrestricted network access.

The preliminary security review remains open. The controlled proof of concept is a separate engineering validation track and does not close the audit.

## Why the upstream installer is prohibited

The upstream install guide runs `uv tool install` against a floating `releases/latest` archive and then `agent-reach setup`. Setup enables default channels and installs additional tools. The update command can update the program and channel tools. OMEGA will not run these commands.

OMEGA must build from the frozen vault source commit. It must resolve dependencies from an approved, content-addressed artifact set, with a complete hash-locked dependency file and recorded SBOM. No `latest` URLs, self-update, channel auto-install, or implicit browser/tool downloads are permitted.

## Stages and acceptance gates

### Stage 0 — source-only preflight

- Fetch only the exact frozen OMEGA vault commit and verify the Git tree SHA.
- Parse Python source with the standard-library AST parser; parse package metadata and the snapshot manifest.
- Do not import Agent Reach modules, execute setup scripts, install dependencies, or contact upstream.
- Run in a fresh GitHub-hosted runner with read-only repository permission, no secrets, no persisted checkout credentials, and a short timeout.

Acceptance: exact vault commit, pinned upstream tree-SHA metadata, expected package identity/version, all Python files parse, no obvious credential files or symlinks. The upstream Git tree object is not independently recomputed from the standalone vault. This stage is not a security certification.

### Stage 1 — dependency preparation

- Produce a complete lock for the exact worker platform and Python version, including transitive hashes.
- Generate an SBOM and retain package names, versions, source URLs, hashes, licences, and build provenance.
- Review every package and any native wheel/build backend before execution.
- Fetch approved artifacts into a quarantined cache; verify hashes before worker installation.
- Keep this preparation environment separate from the eventual workload worker.

Acceptance: reproducible offline installation from the approved cache; no floating dependency or artifact reference; dependency and licence review recorded.

### Stage 2 — disposable runtime build

- Use an ephemeral VM or equivalent strong isolation boundary; do not treat a shared container alone as sufficient isolation for untrusted build scripts.
- Run as non-root with no host mounts, no Docker socket, no cloud identity/metadata route, no control-plane/database route, and bounded CPU, memory, disk, process count, output size, and wall time.
- Mount the frozen source read-only; use a separate scratch volume and destroy it after evidence collection.
- Install only the reviewed locked dependency set. Do not run upstream setup/update.
- Initially disable browser, CDP, OpenCLI, cookie/session reuse, social login, and all optional channels that need credentials.

Acceptance: reproducible build, no unexpected network activity, no host/control-plane access, complete logs and artifact hashes, worker destroyed after run.

### Stage 3 — public read-only channel proof

- Expose only two capability contracts: public web search and public GitHub read. Arbitrary URL reading remains disabled.
- Route requests through the OMEGA gateway; callers cannot submit arbitrary shell commands, raw CLI arguments, install/update operations, arbitrary callback URLs, or custom egress destinations.
- Enforce host allowlists, DNS resolution with IP pinning, rejection of non-global/mixed DNS answers, redirect-by-redirect revalidation, response-size caps, request/time budgets, and rate limits at the worker/gateway boundary. The worker-job schema now requires HTTPS-only egress, at most three redirects, per-redirect DNS validation/pinning, rejection of non-global addresses, disabled proxies, and an independent egress firewall.
- Treat retrieved web/GitHub content as untrusted data. No tool output may change worker policy or issue execution instructions.
- Persist provenance: source URL, retrieval time, channel, adapter version, job/request ID, response digest, and errors.

Acceptance: positive tests for public web/GitHub reads; negative tests for private/loopback/link-local/metadata destinations, DNS rebinding, redirect escape, oversized responses, timeouts, malformed URLs, and attempts to invoke disabled channels.

### Stage 4 — OMEGA capability registration

- Register capabilities as disabled until an administrator approves the exact contract and tested worker image digest.
- Keep capability execution read-only; no publish/post/comment/like/message/follow or account actions.
- Add per-capability health, version, provenance, audit log, timeout, quota, and circuit-breaker state.
- A successful build never auto-publishes or auto-enables a capability.

Acceptance: gateway contract tests, authorization tests, audit-event tests, isolation tests, rollback and worker-destruction tests.

### Stage 5 — security review and permission expansion

The full security audit remains outstanding. Revisit each temporary restriction only after its related finding has evidence-backed remediation and passing regression tests. Audit completion triggers a permissions review; it does not automatically grant unrestricted access.

Any browser-backed, authenticated, social, or write-capable integration requires its own explicit scope decision, threat review, user consent model, and test evidence.

## Current verified state

- Frozen source snapshot: independently verified (136 files; 1,411,115 bytes).
- Preliminary static review: completed with six findings recorded.
- Existing OMEGA worker lease modules: persistence primitives only; no worker HTTP API or execution runtime is enabled.
- Existing worker protocol/schema: still a design contract; no worker API is enabled. The worker-job network policy contract now requires deny-by-default, exact host:port allowlists, HTTPS-only, redirect limits, DNS validation/pinning, rejection of non-global addresses, disabled proxies, and VM-level firewall enforcement. `worker/egress_policy.py` adds pure fail-closed validators for that contract, destination URLs, DNS answers and redirect counts; it is not yet wired to a worker process or firewall.
- Isolated Agent Reach runtime installation: not performed.
- Full declared-dependency candidate locks: produced for Ubuntu 24.04 x86_64 / Python 3.12; not approved.
- Restricted OMEGA web/GitHub import closure: CI verified the selected modules load without YouTube/social/browser channels or third-party packages such as yt-dlp, requests, loguru, PyYAML, Playwright or Selenium.
- Approved third-party dependency lock: no third-party runtime packages are imported by the tested selected-channel closure; worker base-image/build-tool lock remains pending. SPDX 2.3 SBOM for the source bundle: produced, not a runtime-image SBOM.
- Public web/GitHub capability integration: not implemented.
- Full security audit: not completed.

## Next engineering action

The strengthened source preflight and candidate resolver have passed. The candidate lock artifact was inspected and its full runtime set includes YouTube-related dependencies. The upstream CLI eagerly imports all registered channels and browser/session/management code, so the full CLI is not an acceptable first entry point for the restricted two-channel proof. See `docs/integrations/AGENT_REACH_DEPENDENCY_REVIEW.md` for the evidence and decision.

An OMEGA-owned adapter and three source overlays are staged on `agent-reach-omega-adapter`. The lazy registry preserves all fourteen channel registrations and loads only the selected channel. The second overlay removes saved-config and environment-token fallback from GitHub REST. The third restricts the shared HTTP helper to HTTPS on `api.github.com` and `mcp.exa.ai`, resolves and pins public IPs, rejects mixed/non-global DNS answers, validates redirects and ignores environment proxies. CI run [53219313180](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53219313180) passed: all three overlays apply to the immutable vault snapshot, all 136 files and hashes verify, all 92 Python files parse, and 107 repository tests pass, including DNS non-global/reserved/mixed-answer rejection, IP-pinned TLS, redirect controls, malformed URL/port rejection, adapter result-shape/size validation, worker egress-schema validation, pure worker egress-policy tests and disabled capability-manifest checks. CI also generated and validated an SPDX 2.3 SBOM and a reproducible 143-file source ZIP (SHA-256 `587272b5ac4fe1d5eda6dbb3a79942db486c52de913e75268d045ae9c9933014`) by building it twice and comparing bytes. Import-closure tests confirm that the selected web/GitHub modules do not load the other channel families or the previously declared third-party runtime packages. This is source/module validation only: no package distribution was installed and no channel network operation was performed. Next wire `worker/egress_policy.py` into the future worker request path and implement the actual ephemeral VM/network boundary that enforces the schema contract, including independent deny-by-default egress and metadata/control-plane isolation. The current Python transport protections are not a substitute for that boundary. Then add a credential-free real-provider smoke test inside the isolated worker, verify its destruction/rollback, and only afterward consider gateway registration. Keep browser/social/video packs separate and disabled. Do not run the upstream installer.


Capability-pack preservation evidence: CI run [53221441521](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53221441521) passed 108 tests. All fourteen channel entries map to source files in the frozen vault checkout, the source-only bundle includes both the active public-read manifest and the separate-pack inventory, and no pack is enabled. Bundle SHA-256: `267f884dfa212339e28ec75d2f0d7cf7bb8543f9cab224d9db491520b839fb2f`.
## Disabled registry registration endpoint (source implementation)

The OMEGA adapter branch now adds an administrator-protected registration endpoint:

- POST /v1/capabilities/agent-reach
- Reads the repository-pinned integrations/agent_reach/capability-manifest.json; callers cannot submit or override a manifest.
- Verifies the frozen upstream and vault commit identities, package version/licence, disabled/credential-free/read-only flags, runtime-not-installed flags, exact HTTPS host/port allowlist, DNS/redirect/proxy policy, response-size ceiling, and the three fixed read-only operation/channel/method mappings.
- Inserts only a disabled capability and stores the manifest SHA-256 with execution_enabled=false.
- Writes an append-only audit event and serializes check-and-insert to prevent concurrent duplicate registrations.
- Rejects repeated registration and policy mismatches. It does not create a worker, make provider calls, or grant execution permission.

The route reuses OMEGA's existing require_admin dependency. In production, configure OMEGA_HUB_ADMIN_API_KEY; production mode fails closed if it is missing. In non-production mode, the existing application dependency intentionally permits local development without a configured key, so that mode must not be exposed as a public administrative service.

Tests cover disabled registration/audit, altered runtime and write-operation rejection, unapproved egress host rejection, configured-admin-key enforcement, duplicate-registration rejection, exact disabled-operation policy and required provenance fields. Latest source CI is tracked on the open draft PR; registration does not change the runtime status above.
## Worker response-size contract hardening

The worker-job-v1 network policy schema and its fail-closed Python validator now require max_response_bytes, bounded to 1..5,242,880 bytes. The normalized EgressPolicy exposes this ceiling for a future transport to enforce. Tests cover missing/invalid policy fields and bounds, and the schema test asserts the same ceiling.

Important limitation: this is contract validation only. No worker transport currently consumes the field, no HTTP response stream is being capped by a running worker, and no VM firewall has been provisioned. The field must be enforced while streaming response bodies (not only after buffering) when the worker HTTP path is implemented.