# Agent Reach — Preliminary OMEGA Security Review

**Review date:** 2027-01-01  
**Source:** `ukaeke-stack/omega-vault-agent-reach`  
**Pinned source commit:** `6b0b283ef90c6078ba1e49d84bfd8b1b24b05722`  
**Source tree:** `2992f3cac1331e6dee02687ae044d7ba19f6e0a0`  
**Review type:** Static source/configuration inspection through the preserved public snapshot  
**Decision:** **NO-GO for runtime installation or production execution pending remediation and isolated validation.**

This is a preliminary review, not a complete independent security audit. No source code was executed, no dependencies were installed, no browser was launched, and no credentials were supplied.

## Scope actually inspected

- Package metadata and dependency declarations: `pyproject.toml`, `constraints.txt`.
- Installation instructions: `docs/install.md`.
- CLI entry point and configuration handling.
- URL validation helper: `agent_reach/utils/url.py`.
- Process and HTTP execution helper: `agent_reach/runtime/run.py`.
- Browser lifecycle, browser bridge, CDP client, and CloakBrowser installer.
- Web and GitHub channel implementations.
- Upstream GitHub Actions workflow definitions.
- Existing project security policy and OMEGA integration assessment.

This was not a line-by-line review of all 136 files, all channel adapters, all transitive dependencies, or all third-party binaries/extensions.

## Findings and risk register

### AR-01 — Public URL validation does not itself establish a safe network destination
**Severity:** High pending validation  
**Evidence:** `agent_reach/utils/url.py`; `agent_reach/channels/web.py`; `agent_reach/runtime/run.py`.

The URL helper rejects private literal IP addresses, selected local hostnames, user-info authorities, malformed ports, and non-HTTP(S) schemes. However, the inspected helper does not resolve hostnames and validate every resolved address. The generic HTTP helper uses `urllib.request.urlopen`, which follows redirects without an application-level revalidation of each redirect destination.

**Impact:** Hostname resolution changes, unusual DNS answers, or redirect chains may bypass the helper's initial hostname-only checks if a call path reaches a network location from a privileged worker. This is a potential SSRF boundary weakness, not a demonstrated exploit in this review.

**Required control:** OMEGA worker egress must deny loopback, RFC1918, link-local, carrier-grade NAT, IPv6 unique-local/link-local, cloud metadata, and internal service ranges at the network layer. Add DNS resolution checks and redirect-by-redirect destination validation to any direct-fetch path; test IPv4, IPv6, mapped/legacy encodings, rebinding, alternate ports, and redirects.

### AR-02 — Installation and setup perform dynamic third-party downloads
**Severity:** High  
**Evidence:** `docs/install.md`; `agent_reach/backends/cloak.py`; `agent_reach/runtime/browser.py`; `agent_reach/backends/opencli.py`.

The documented setup flow installs from a GitHub release archive and runs setup operations that can install external tools. The browser backend can download/install CloakBrowser and retrieve an OpenCLI release/extension. These assets are separate from the preserved Python source snapshot and are not pinned by the source-tree manifest.

**Impact:** A verified source snapshot does not make subsequently downloaded installers, browser binaries, Node packages, or extensions immutable or trustworthy. A compromised or changed release asset could execute inside the worker.

**Required control:** Do not run the upstream setup command on the OMEGA control plane. Build a separate dependency bill of materials; pin exact versions and immutable asset digests; verify signatures/provenance where available; cache approved assets; disable runtime self-update and latest-release resolution; require review before updating any binary or extension.

### AR-03 — Browser automation has a high-value credential boundary
**Severity:** High  
**Evidence:** `agent_reach/runtime/browser.py`; `agent_reach/runtime/cdp.py`; `agent_reach/runtime/bridge.py`; README session documentation.

The project maintains a dedicated browser profile and interacts with it through a local Chrome DevTools Protocol endpoint and an OpenCLI bridge. Documentation describes optional reuse of site login sessions and cookie-based channels.

**Impact:** Browser profiles, cookies, local debugging endpoints, and extension bridges are sensitive assets. If exposed to another local process, a compromised adapter, or an overly broad worker, they could enable account/session access beyond the intended read operation.

**Required control:** Initial OMEGA deployment must disable browser and cookie-based channels entirely. If later approved, isolate one disposable browser profile per job/tenant, bind debugging ports to loopback only, prevent host-profile mounts, block access from unrelated workloads, and use explicit per-site user consent with credential redaction and deletion tests.

### AR-04 — Dependency pinning is incomplete for reproducible OMEGA builds
**Severity:** Medium  
**Evidence:** `pyproject.toml`; `constraints.txt`.

The project declares lower-bound dependencies for several runtime packages, while the constraints file pins a small selected set. The reviewed files do not constitute a complete hash-locked transitive dependency lockfile for a reproducible offline build.

**Impact:** Rebuilding the same source revision at a later date can resolve different transitive packages or artifacts.

**Required control:** Generate a complete platform-specific lock with hashes/SBOM, build in a clean environment from the OMEGA snapshot, retain the wheel and dependency artifacts, and verify the build output digest.

### AR-05 — Upstream CI workflows are not suitable as OMEGA trust policy
**Severity:** Medium  
**Evidence:** `.github/workflows/pytest.yml`; `.github/workflows/release.yml`.

The upstream workflows use third-party GitHub Actions through mutable version tags (for example, `actions/checkout@v4` and `actions/setup-python@v5`). Their CI can provide useful test evidence but does not satisfy OMEGA's action pinning or supply-chain requirements.

**Required control:** Do not execute the copied upstream workflows with OMEGA secrets or privileged permissions. Recreate a minimal OMEGA-owned validation workflow using immutable action commit SHAs, least-privilege permissions, no secrets, and isolated runners.

### AR-06 — Read-only product intent is not a security sandbox
**Severity:** Medium  
**Evidence:** README, CLI/runtime architecture, process helper.

The README describes read-only platform behaviour. The runtime can launch subprocesses, browser tooling, and external channel clients. Read-only channel semantics do not prevent a compromised dependency or parser from executing code or accessing worker resources.

**Required control:** Enforce read-only operations at the OMEGA capability gateway and worker boundary. Do not expose arbitrary CLI arguments, shell access, browser CDP, cookie import, or install/update commands to untrusted callers.

## Positive controls observed

- Configuration uses safe YAML loading, size limits, private file modes, atomic writes, and symlink checks in the inspected paths.
- The process helper uses argument arrays rather than shell command strings, applies timeouts, and attempts to terminate child process groups.
- The URL helper rejects several unsafe URL forms and non-public literal IP addresses.
- Browser state and configuration are designed to live under a dedicated Agent Reach directory rather than automatically reusing the host browser profile.
- The source snapshot is independently hash-verified and has no automatic upstream synchronization.

These controls reduce specific risks but do not close the findings above.

## Mandatory OMEGA runtime boundary

Before any installation test:

1. Create a disposable, non-root worker with no host filesystem mounts other than a dedicated scratch directory.
2. Supply no GitHub PAT, cloud credentials, browser cookies, or production secrets.
3. Deny all network egress by default; allow only explicitly documented package/artifact mirrors during a separate dependency preparation phase.
4. Disable browser, CDP, OpenCLI, cookie/session reuse, install/update, and all optional logged-in social channels.
5. Build only from the immutable OMEGA vault commit, never from upstream or a floating release URL.
6. Run static scanners, secret scanners, dependency/SBOM generation, unit tests, and adversarial URL/redirect tests.
7. Record tool versions, exact commands, exit codes, artifacts, and logs. Treat every failure as a blocker until triaged.
8. Start with a minimal public web/GitHub read-only proof of concept behind the OMEGA gateway. Apply strict request, response-size, time, process, and egress limits.
9. Require a separate approval before enabling any browser-backed or authenticated channel.

## Current status

| Gate | Status |
|---|---|
| Independent source preservation | Verified |
| Preliminary static review | Completed; findings recorded |
| Full line-by-line audit | Not completed |
| Dependency/SBOM and secret scan | Not run |
| Isolated build and tests | Not run |
| SSRF/redirect adversarial tests | Not run |
| Browser/session isolation tests | Not run |
| Runtime installation approval | **Not approved** |
| Production integration | **Not approved** |

## Next review batch

1. Complete review of all channel adapters, installers, and browser extension/update paths.
2. Run non-executing static analysis and secret/dependency scans against the pinned source in a disposable CI runner.
3. Build a locked dependency set from approved artifacts.
4. Run unit tests and focused adversarial tests in a no-secrets, restricted-egress worker.
5. Update this report with exact tool versions, artifacts, test results, and remediations before reconsidering runtime approval.


## Latest source-level validation update — 2027-01-02

The OMEGA adapter branch has since added a narrow public-read adapter, lazy channel registry overlay, credential-free GitHub REST path, fixed-host HTTPS/redirect guard, capability-pack inventory, and disabled capability registration path. The current exact PR head `8992b57e35c0520e5368c100d17c4c120235a901` passed OMEGA CI run [53265664457](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53265664457):

- 132 tests passed; 3 deprecation warnings.
- 136 frozen source files and their SHA-256 inventory verified.
- 92 Python source files parsed without executing them during the static parse stage.
- Three OMEGA overlays applied successfully.
- A 145-file source-only bundle reproduced byte-for-byte twice.
- Source bundle SHA-256: `fbce5d6b48bf2b2e3151fbaa813dc68dce473edd0f911318aad9d7c5bd7da318`.
- SPDX 2.3 source-bundle SBOM generated and structurally checked.
- Adapter provenance now records both the original upstream source identity and the separate OMEGA vault identity.

These results strengthen source-integrity and adapter-level evidence only. They do **not** complete the full security audit and do not demonstrate an installed or isolated runtime, real provider requests, actual network-firewall enforcement, or production readiness. The candidate dependency lock remains unapproved. The capability remains disabled. All mandatory runtime-boundary controls and open findings in this review remain in force.

The next security gate is artifact-level dependency review and a hash-verified offline build in a disposable environment. Only after that can a separately isolated worker be considered for credential-free provider-call testing. No production credentials or browser sessions are to be introduced.
