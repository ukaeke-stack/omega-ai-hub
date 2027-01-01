# Agent Reach — preliminary dependency and install-surface review

**Status:** static review only; no Agent Reach dependencies were installed or executed. The source-integrity gate has passed. Candidate workflow run [53211505196](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53211505196) reached the resolver bootstrap but failed because its pip-tools version-check command was invalid; the workflow was corrected in commit `788f568368598d2d241ac5780da5db1f007ecf93` and awaits rerun.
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

The vault's `constraints.txt` pins a tested set:
- requests 2.32.5
- loguru 0.7.3
- PyYAML 6.0.3
- yt-dlp 2026.8.19
- yt-dlp-ejs 0.8.0
- Development tools are also pinned there.

**This is not a complete lockfile.** It contains no transitive package hashes, does not pin every transitive dependency, and is not sufficient to reproduce a verified offline install. It must not be represented as a supply-chain lock. A new manual workflow at `.github/workflows/agent-reach-dependency-candidate.yml` extracts the frozen runtime/build requirements and attempts wheel-only hash lock resolution for Ubuntu 24.04 x86_64 / Python 3.12. It is not yet run; its output is expressly a candidate and must not be installed or treated as approved.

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

## 5. Required dependency-lock work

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

No dependency installation, package import, or source build has been performed by this review.

## 6. Current disposition

| Item | Status |
|---|---|
| Frozen source snapshot | Independently preserved |
| Static source preflight | Passed: run [53210838048](https://github.com/ukaeke-stack/omega-ai-hub/actions/runs/53210838048); 136 files and all hashes verified |
| Declared dependency inventory | Reviewed |
| Candidate dependency resolver | Workflow committed; not yet run; output is non-approved candidate only |\n| Complete hash-locked dependency set | Not produced |
| SBOM | Not produced |
| Tool installer isolation | Not implemented |
| Isolated runtime | Not installed |
| Public web/GitHub capability gateway | Not implemented |
| Full security audit | Open |

## 7. Next gate

The strengthened source preflight has passed. The first dependency candidate run failed before dependency resolution because the workflow called an invalid pip-tools version-check command; this was corrected and requires rerun. A successful resolver run is not approval: review every package/artifact and licence, pin and verify the resolver bootstrap, generate an SBOM, then perform a hash-verified offline install in a separate disposable build environment. If any package lacks a compatible wheel, stop and review it rather than building an sdist.
