# OMEGA AI HUB

OMEGA AI HUB is the independent capability registry and execution control plane for the Omega ecosystem. It is designed to discover, assess, install, expose, monitor, and govern reusable AI tools and open-source projects.

It is separate from OMEGA AUTONOMOUS. Authorised applications may consume Hub capabilities through APIs or MCP; the Hub remains independently operable.

> **Status: foundation scaffold with a web command-center interface.** The interface exposes existing discovery, registry, vault and governance APIs. It does not claim that external repositories, models, GPUs or integrations have been installed or validated. AI inference and multimodal generation remain gated until an isolated runtime is implemented and approved.

## Web command center

The web interface is served from the same FastAPI application:

- `/` — responsive OMEGA workspace and command center.
- `/assets/*` — local UI assets.
- `/docs` — API documentation.
- `/health` — API and database health.

The UI is wired to the real control-plane endpoints for public GitHub discovery, repository inspection/evaluation/preflight, candidate registry, capability registry, installation-request queue, vault inventory and audit events. Administrative calls use an `X-Omega-Admin-Key` entered for the current page session only. The key is not stored in local storage or committed to source.

The command composer supports repository discovery and read-only repository inspection. Requests requiring an AI execution runtime are explicitly reported as unavailable; the interface does not fake image/video generation, model inference, 3D generation or arbitrary tool execution.

## Product boundaries

- Discovery is not installation.
- Registration is not operational validation.
- Public repositories and build scripts are untrusted input.
- No authentication bypass.
- No secrets in Git.

## Planned platform modules

1. Repository Discovery Engine
2. Repository Intelligence and evaluation
3. Installation Manager with isolated build workers
4. Execution Engine with isolated runtimes
5. AI Capability Registry
6. Model Manager
7. API and MCP Gateway
8. Security Centre
9. Resource Manager
10. Update Manager
11. Execution History and observability
12. Admin Console

## Lifecycle

`discover → inspect → evaluate → approve → install in isolation → test → register → authorize → execute → monitor → update/retire`

Every transition must be recorded. Failed or unverified candidates remain non-executable.

## Run locally

Requirements: Python 3.11+.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
uvicorn app.web:app --reload
```

Set `OMEGA_HUB_DB` to choose the SQLite database path. For deployments, set `OMEGA_HUB_ENV=production` and configure a high-entropy `OMEGA_HUB_ADMIN_API_KEY` in the hosting provider's secret manager. Administrative routes require the `X-Omega-Admin-Key` header. Never commit credentials.

## Current API surface

- `GET /health`
- `GET /v1/vault/sources`
- `GET /v1/discovery/github/search?query=...`
- `GET /v1/discovery/github/inspect?url=...`
- `GET /v1/discovery/github/analyze?url=...`
- `GET /v1/discovery/github/evaluate?url=...`
- `GET /v1/discovery/github/install-plan?url=...`
- `POST /v1/discovery/github/import?url=...`
- `GET /v1/repositories`
- `POST /v1/repositories/{repository_id}/review-decisions`
- `POST /v1/repositories/{repository_id}/installation-jobs`
- `GET /v1/installation-jobs`
- `GET /v1/capabilities`
- `GET /v1/audit-events`

The installation preflight does not clone repositories, execute build scripts or grant installation approval. A queued installation request does not mean code has been installed.

## Independent source preservation

Every third-party tool approved for installation must first be preserved in an independent OMEGA-controlled repository in the [OMEGA Independent Repository Vault](docs/INDEPENDENT_REPOSITORY_VAULT.md). OMEGA installs from the verified, pinned vault copy—not upstream. The destination is a standalone repository, not an automatically synchronised fork. Copying remains subject to source and asset licences.
