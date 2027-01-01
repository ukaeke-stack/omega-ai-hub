# OMEGA AI HUB

OMEGA AI HUB is the independent capability registry and execution control plane for the Omega ecosystem. It is designed to discover, assess, install, expose, monitor, and govern reusable AI tools and open-source projects.

It is a separate product from [OMEGA AUTONOMOUS](https://github.com/ukaeke-stack/omega-autonomous). Omega Autonomous may consume Hub capabilities through authenticated APIs or MCP; the Hub must remain independently operable.

> **Status: foundation scaffold.** This repository currently establishes the architecture and a minimal API foundation. It does not claim that external repositories, models, GPUs, or integrations have been installed or validated.

## Product boundaries

- **Discovery is not installation.** A repository record is only a candidate until its source, license, dependencies, security posture, and runtime requirements are assessed.
- **Registration is not operational validation.** A capability becomes executable only after a controlled installation and a successful capability-specific health/test procedure.
- **No implicit trust.** Public repositories and their build scripts are untrusted input. Do not execute them on the Hub control-plane host.
- **No authentication bypass.** CAPTCHA, MFA, paywalls, and access controls are not to be bypassed.
- **No secrets in Git.** Provider keys, tokens, passwords, signing keys, and private credentials belong in a secret manager or deployment environment.

## Planned platform modules

1. Repository Discovery Engine
2. Repository Intelligence and evaluation (license, maintenance, provenance, dependencies, vulnerabilities, resource requirements)
3. Installation Manager (isolated build and deployment jobs)
4. Execution Engine (containerized or remote runtime)
5. AI Capability Registry (standard capability contract and lifecycle)
6. Model Manager (model metadata, source, hardware requirements, provider configuration)
7. API and MCP Gateway
8. Security Centre (policy, secrets references, approvals, audit)
9. Resource Manager (CPU, RAM, GPU, storage, quotas and cost limits)
10. Update Manager (version pinning, review, rollback)
11. Execution History and observability
12. Admin Console

## Lifecycle

`discover → inspect → evaluate → approve → install in isolation → test → register → authorize → execute → monitor → update/retire`

Every transition must be recorded. Failed or unverified candidates remain non-executable.

## Initial implementation

The first milestone is a small, independently deployable control-plane API with a persistent registry and audit trail. Runtime installation and execution are deliberately separated and will be added behind explicit policy gates.

### Run locally

Requirements: Python 3.11+.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000/docs` for the development API documentation and `/health` for the health check.

Set `OMEGA_HUB_DB` to choose the SQLite database path. The default is `./data/omega_hub.db`. Set `GITHUB_TOKEN` in the deployment environment to use a GitHub token for higher API rate limits; never commit it. For deployments, set `OMEGA_HUB_ENV=production` and configure a high-entropy `OMEGA_HUB_ADMIN_API_KEY` in the hosting provider's secret manager. Administrative POST routes and audit-event reads then require the `X-Omega-Admin-Key` header. In local development, an unset key leaves these routes open; do not expose that mode publicly.

### Current API surface

- `GET /health` — process and database health
- `GET /v1/vault/sources` — read-only snapshot inventory, ownership destination, pinned source SHA, and verified/pending counts; never returns credentials
- `POST /v1/repositories` — register a repository candidate
- `GET /v1/discovery/github/search?query=...` — search public GitHub repository metadata (read-only)
- `GET /v1/discovery/github/inspect?url=...` — inspect repository metadata and root filenames without cloning or executing code
- `GET /v1/discovery/github/analyze?url=...` — pin the current default-branch commit and read bounded root dependency manifests without executing code
- `GET /v1/discovery/github/evaluate?url=...` — return maintenance signals and OMEGA's free/self-hosted policy screen (README and license metadata only; not installation approval)
- `GET /v1/discovery/github/install-plan?url=...` — generate a source-revision-pinned, manifest-based installation preflight; no commands are executed and unsupported adapters block automatic installation
- `POST /v1/discovery/github/import?url=...` — save an inspection snapshot as an unapproved registry candidate
- `GET /v1/repositories` — list candidates
- `GET /v1/repositories/{repository_id}` — retrieve a candidate
- `POST /v1/repositories/{repository_id}/review-decisions` — append a review decision pinned to a verified full GitHub commit SHA (admin-only)
- `GET /v1/repositories/{repository_id}/review-decisions` — retrieve append-only review history (admin-only)
- `POST /v1/repositories/{repository_id}/installation-jobs` — queue an exact approved revision only after the matching source commit has a verified standalone OMEGA vault snapshot with recorded SHA-256 provenance (admin-only; does not execute code)
- `GET /v1/installation-jobs` — list installation requests (admin-only)
- `GET /v1/repositories/{repository_id}/installation-jobs` — list installation requests for one repository (admin-only)
- `POST /v1/capabilities` — register a capability record
- `GET /v1/capabilities` — list capabilities
- `GET /v1/audit-events` — inspect recorded control-plane events

The installation preflight identifies runtime adapters from bounded root manifests, but is not an installer: it emits no executable commands, does not clone repositories, and does not run build scripts. Analysis pins a commit SHA and parses only a bounded set of supported root manifests; it does not resolve transitive dependencies or certify safety. Parsed direct dependencies are evidence, not proof of compatibility. The initial API is a development foundation, not yet a production security boundary. Authentication, authorization, signed installation attestations, remote execution isolation, and an MCP server are subsequent milestones. Do not expose this scaffold publicly as an unrestricted write API.

## OMEGA free and self-hosted catalogue policy

OMEGA prioritizes projects that can be installed and run without mandatory paid API keys, paid subscriptions, or compulsory third-party accounts. The repository evaluation endpoint screens the declared SPDX license and bounded README text for explicit mandatory external dependencies.

The policy has three outcomes:

- `candidate_for_free_self_hosted_testing` — no mandatory paid/API/account requirement was detected and the license identifier is on the screening allowlist. This is **not** proof of free operation.
- `manual_review` — license or README evidence is missing or unavailable.
- `blocked` — explicit mandatory paid/API/account dependency was detected, or the license is outside the recognized open-source screening allowlist.

A candidate is only labelled **FREE AND OPERATIONAL** after OMEGA installs it in isolation and verifies a successful run without paid API credentials or compulsory external accounts. Model weights, datasets, dependencies, GPU compute, storage, and bandwidth require separate license and cost checks. Optional external integrations must remain disabled by default.

## Integration principles

- Stable IDs and versioned API contracts.
- Explicit capability states: `candidate`, `under_review`, `approved`, `installed`, `validated`, `disabled`, `failed`, `retired`.
- Each capability declares inputs, outputs, permissions, runtime, resource envelope, network requirements, and health-check method.
- Executions use least privilege, per-job isolation, timeouts, quotas, and immutable audit events.
- Omega Autonomous receives only explicitly granted capabilities and scopes.

## Public repository notice

This repository is public by owner decision. Keep credentials, private deployment details, internal endpoints, and sensitive operational data out of commits and issues. Review every future contribution for secrets and unsafe execution paths.

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and [docs/SECURITY.md](docs/SECURITY.md).

## Review workflow

Review decisions are append-only and must reference a full commit SHA verified against the registered GitHub repository. Administrative routes require the configured admin key in production.



## Independent source preservation

Every third-party tool approved for installation must first be preserved in an independent OMEGA-controlled repository in the [OMEGA Independent Repository Vault](docs/INDEPENDENT_REPOSITORY_VAULT.md). OMEGA installs from the verified, pinned vault copy—not from upstream. The destination must be a standalone repository, not an automatically synchronised fork. This protects the preserved source if upstream is deleted or changed; it does not transfer copyright or guarantee external dependencies remain available. Copying is subject to the source and asset licences. A missing or restrictive licence blocks copying pending review.
