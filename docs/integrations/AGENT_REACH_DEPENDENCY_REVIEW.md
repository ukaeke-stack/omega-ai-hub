# Agent Reach — preliminary dependency and install-surface review

**Status:** static review only; no Agent Reach dependencies were installed or executed. Source-integrity gate passed. Candidate resolver workflow [53211771683](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53211771683) completed successfully and produced hash-bearing candidate locks. These remain non-approved pending import-closure review, bootstrap pinning, package provenance/licence review, SBOM, and offline installation.
**Source:** OMEGA vault snapshot commit `5af4126c3dd563fcb2e6bc13ec763218510569e7`
**Upstream source commit:** `6b0b283ef90c6078ba1e49d84bfd8b1b24b05722`
**Package:** `agent-reach==1.6.3`

## 1. Declared Python dependency state

The frozen `pyproject.toml` declares these runtime dependencies:

| Requirement | Pin quality |
|---|---|
| `requests>=2.28` | Lower bound only |
| `loguru>=0.7` | Lower bound only |
| `pyyaml>=6.0` | Lower bound only |
| `yt-dlp[default]==2026.8.19` | Exact direct version; extras expand dependency surface |

The project also declares `hatchling` as an unpinned build-system requirement. The `dev` extra includes pytest, ruff, mypy and typing packages with lower bounds.

The successful candidate run resolved the full declared runtime set to 13 packages (594 candidate SHA-256 entries) and the build set to 6 packages (6 hashes), for Ubuntu 24.04 x86_64 / Python 3.12. The runtime lock includes `yt-dlp[default]`, `yt-dlp-ejs`, Brotli and other YouTube-related transitive packages. This is the declared full-package closure, not proof that those packages are needed for OMEGA's approved web/GitHub-only scope. Candidate artifact digest: `sha256:040a462056da30691df36e6c52fc7a51c1724d904164dc1c1caca58796ce9107`.

The vault's `constraints.txt` pins a tested set:
- requests 2.32.5
- loguru 0.7.3
- PyYAML 6.0.3
- yt-dlp 2026.8.19
- yt-dlp-ejs 0.8.0
- Development tools are also pinned there.

**This is not a complete lockfile.** It contains no transitive package hashes, does not pin every transitive dependency, and is not sufficient to reproduce a verified offline install. It must not be represented as a supply-chain lock. The manual workflow at `.github/workflows/agent-reach-dependency-candidate.yml` extracts the frozen runtime/build requirements and resolves wheel-only hash-lock candidates for Ubuntu 24.04 x86_64 / Python 3.12. Run [53211771683](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53211771683) passed; its output is expressly a candidate and must not be installed or treated as approved.

## 2. Additional tool installation surface

Static inspection of `agent_reach/runtime/tools.py` confirms that the product has a tool manager capable of installing packages and system tools independently of the Python dependency set. Examples include:
- pip-installed channel helpers such as `cloakbrowser`, `bilibili-cli`, and `boss-agent-cli`;
- npm-installed OpenCLI;
- Node.js, uv, ffmpeg and Chrome prerequisites;
- a Node.js release selected dynamically from the current LTS index;
- uv installed through a downloaded installer script;
- package specifications that may be version-ranged rather than content-addressed.

The OpenCLI install path uses `--ignore-scripts`, which is a useful mitigation, but does not make the entire installer safe. Other tool installers and downloaded artifacts require separate review.

**OMEGA decision:** do not call `agent-reach setup`, `add`, `update`, browser setup, or any upstream tool-management command in the initial proof of concept. Do not install channel helpers or browser components.

## 3. Public GitHub channel observations

Static inspection of `agent_reach/channels/github.py` shows:
- the GitHub channel can use the `gh` CLI first;
- its REST fallback uses `https://api.github.com`;
- it reads `GH_TOKEN` or `GITHUB_TOKEN` from the environment and can also read a saved GitHub token from Agent Reach configuration.

For OMEGA's credential-free public-read proof:
- do not mount or pass GitHub credentials;
- force the REST backend explicitly rather than allowing the `gh` CLI path;
- verify the worker environment contains no inherited `GH_TOKEN` or `GITHUB_TOKEN`;
- limit requests to public repository, issue and pull-request read endpoints;
- reject arbitrary API paths and caller-controlled headers.

Unauthenticated GitHub API rate limits must be handled as an expected operational constraint, not bypassed with a hidden token.

## 4. Public web channel observations

Static inspection of `agent_reach/channels/web.py` shows external hosted-reader/search dependencies, including Jina Reader and Exa's hosted MCP endpoint. The web channel also uses the shared HTTP helper and the public URL normalization helper.

The shared HTTP helper has a response-size cap, and the web channel has its own response-size limit. These are useful controls, but they do not resolve the previously recorded DNS rebinding and redirect revalidation risks. The gateway/worker network boundary must enforce public-destination policy independently.

Treat all retrieved page content as untrusted input. The first integration must be read-only and must not allow retrieved content to invoke commands, alter policy, or trigger tool installation.

## 5. Import-closure and integration-boundary finding

The upstream CLI is not a two-channel-only entry point. `agent_reach.runtime.cli` imports `agent_reach.channels`, whose package initializer eagerly imports every channel module (including YouTube, social, and other optional channels), then imports browser/session/management modules. Consequently, simply installing the declared package and invoking its standard CLI would load a much wider capability surface than OMEGA has approved. Removing `yt-dlp` from a lock without changing and testing this import path would be unsafe and could break startup.

The web and GitHub channel modules themselves use Python standard-library HTTP/URL modules and Agent Reach's internal runtime/result/URL helpers. However, the GitHub fallback reads `GH_TOKEN`/`GITHUB_TOKEN` and saved config; the existing HTTP helper follows urllib redirects without the required gateway-level redirect revalidation; the web channel also contacts fixed hosted reader/search services. These facts mean a minimal dependency lock alone does not establish the required isolation or egress policy.

**Engineering decision:** do not run the full upstream CLI for the initial proof. Keep the immutable vault unchanged. Build an OMEGA-owned, narrowly scoped adapter/worker boundary that exposes only the approved public web and public GitHub read contracts, or perform a reviewed upstream refactor in a separate OMEGA integration layer. Preserve source provenance and licence notices for any copied/adapted code. Do not use dynamic import tricks to bypass the package registry. The exact adapter import closure must be tested before reducing dependencies.

## 6. Required dependency-lock work

Before runtime installation:
1. Choose the exact worker OS/architecture and Python minor version.
2. Determine the import closure for the two approved read-only capabilities without executing package code in the source-review stage.
3. Decide whether a minimal dependency subset can safely exclude YouTube-only dependencies; do not assume it can until import-closure tests confirm.
4. Resolve every direct and transitive dependency for the exact platform.
5. Produce a complete lock with hashes for every wheel/sdist, including the build backend and build requirements.
6. Generate an SPDX or CycloneDX SBOM from the resolved artifact set.
7. Record package source/index, exact version, artifact filename, SHA-256, licence metadata, and provenance.
8. Review native extensions, build backends, install hooks, and source distributions.
9. Verify a reproducible offline install from a quarantined artifact cache in a separate disposable build environment.
10. Transfer only the approved immutable runtime image/artifacts into the isolated worker.

No Agent Reach distribution has been installed or built. CI imported the selected web/GitHub modules directly from the verified and patched source tree; it did not invoke channel network operations.

## 7. Current disposition

| Item | Status |
|---|---|
| Frozen source snapshot | Independently preserved |
| Static source preflight | Passed: run [53210838048](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53210838048); 136 files and all hashes verified |
| Declared dependency inventory | Reviewed |
| Candidate dependency resolver | Passed: run [53211771683](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53211771683); output remains non-approved candidate only |
| Full declared-dependency candidate locks | Produced; not approved |
| OMEGA adapter + lazy-registry and no-credential GitHub overlays | CI passed at run [53216546528](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53216546528); 86 tests passed, including selected-channel import closure and fixed-host/redirect negative tests |
| Agent Reach adapter third-party runtime import closure | CI test passed with no `yt-dlp`, `requests`, `loguru`, `yaml`, Playwright or Selenium imports for selected web/GitHub modules; no distribution install performed |
| Fixed-host HTTPS + redirect policy | CI passed: exact host allowlist, DNS validation and IP-pinned TLS, redirect target/final URL checks, proxy bypass and negative tests |
| Deterministic source bundle | Produced and byte-reproducibility verified in run [53217047404](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53217047404); SHA-256 `587272b5ac4fe1d5eda6dbb3a79942db486c52de913e75268d045ae9c9933014` |
| SPDX 2.3 SBOM | Generated and structurally validated; 2 packages and 143 file records; OMEGA licence intentionally `NOASSERTION` |
| SBOM | SPDX 2.3 source-bundle SBOM produced and structurally validated; runtime-image SBOM not produced |
| Tool installer isolation | Not implemented |
| Isolated runtime | Not installed |
| Public web/GitHub capability gateway | Not implemented |
| Full security audit | Open |

## 8. Next gate

The strengthened source preflight and corrected candidate resolver have passed. The candidate locks were inspected: the full runtime dependency set retains YouTube-related packages. Static import review shows the upstream CLI eagerly imports all channels and management/browser code. OMEGA therefore uses its own adapter and lazy-registry overlay, plus a GitHub overlay that removes ambient/saved credential fallback and an HTTP overlay that restricts requests and redirects to two exact HTTPS provider hosts. CI verified that selecting the web and GitHub channels does not import YouTube/social/browser modules or the declared third-party runtime packages (`yt-dlp`, `requests`, `loguru`, `PyYAML`, Playwright, Selenium). The selected module import closure is therefore standard-library-only in the tested Python 3.12 environment. The fixed-host/redirect overlay, deterministic source bundle and SPDX SBOM passed in CI run [53219313180](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53219313180); 107 repository tests passed and the source archive was byte-identical across two builds. The next gate is to independently confirm all runtime paths and packaging behavior, then build the artifact lock/SBOM for the actual worker image. The source-bundle SBOM is not a substitute for a runtime-image SBOM; no approved third-party runtime lock or offline installation exists yet. Do not install the broad upstream extras. Pin and verify the resolver/bootstrap chain, generate an SBOM, review every artifact and licence, and perform a hash-verified offline install in a separate disposable build environment. If any package lacks a compatible wheel, stop and review it rather than building an sdist.


## Multi-pack preservation decision

The source bundle now carries `capability-packs.json`, a machine-readable inventory of all fourteen upstream channels grouped into seven capability packs. CI asserts that all fourteen unique channel names are represented and that no pack is enabled. Browser/social, video, podcast, finance, jobs and community channels remain preserved; their dependencies are not discarded, but they are excluded from the first public-read runtime until individually reviewed and approved. Likely tool requirements in this inventory are static-analysis findings only, not locked or approved dependencies.


Latest capability-pack validation: CI run [53221441521](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53221441521) passed 108 tests. It verifies the 14 unique channel names in the pack inventory map to actual channel source files in the frozen vault checkout. The reproducible 145-file source bundle SHA-256 is `267f884dfa212339e28ec75d2f0d7cf7bb8543f9cab224d9db491520b839fb2f`.

## 9. Latest adapter and CI verification — 2027-01-02

The current draft PR head is `8992b57e35c0520e5368c100d17c4c120235a901`. GitHub Actions run [53265664457](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53265664457) completed successfully against this exact head.

Verified in that run:

- **132 tests passed; 3 warnings**.
- All 136 frozen vault source files and their recorded hashes were verified.
- All three OMEGA source overlays applied and passed their patch checks.
- 92 Python source files were AST-parsed.
- The source bundle was reproduced byte-for-byte in two independent build directories.
- The resulting 145-file source archive SHA-256 was `fbce5d6b48bf2b2e3151fbaa813dc68dce473edd0f911318aad9d7c5bd7da318`.
- The source-only SPDX 2.3 SBOM was generated and structurally checked.
- The source archive and SBOM were uploaded as artifact `agent-reach-omega-public-read-source`, artifact ID `18452043164`, with 14-day retention.
- The provenance test now distinguishes the original upstream repository/commit from the independent OMEGA vault repository/commit.

This run is **source-level CI**, not an installed runtime test. The archive contains source and integration overlays; it does not establish a safe runtime image or prove provider calls. The three warnings include FastAPI/Starlette/httpx deprecations; they did not fail the run.

### Remaining hard blockers

1. Candidate dependency locks are still not approved. The resolver/bootstrap chain and every artifact still require independent provenance/licence review and a hash-verified offline installation.
2. The selected-channel import-closure test is not equivalent to testing a built, installed distribution.
3. There is no isolated Agent Reach runtime image and no runtime-image SBOM.
4. Egress rules and DNS/redirect controls have not been wired to a real worker network boundary.
5. No actual provider call has been made from an isolated, credential-free worker.
6. No worker HTTP execution API has been wired to this adapter.
7. The full security audit remains open; the capability remains disabled and requires explicit admin approval.

Do not infer runtime readiness from the successful source CI. Continue with dependency artifact review and isolated build preparation before any Agent Reach installation or provider call.
