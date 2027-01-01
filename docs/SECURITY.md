# Security baseline

OMEGA AI HUB is intended to handle arbitrary third-party code. Security must be designed before enabling automated installation or execution.

## Free/self-hosted catalogue policy

OMEGA's free catalogue is limited to projects intended to run without mandatory paid API credentials, paid subscriptions, or compulsory third-party accounts. The initial evaluator uses repository SPDX license metadata and bounded README text to identify explicit requirements.

This is a conservative screening stage, not a definitive dependency or license audit:
- Missing license or README evidence produces manual review, not approval.
- A README that explicitly requires paid APIs, API keys, or external accounts is blocked from the free catalogue.
- License identifiers outside the maintained allowlist are blocked for this catalogue policy until reviewed.
- Dependencies, model weights, datasets, build scripts, and downloaded assets must be inspected separately.
- The installer must test the tool with external credentials absent and with outbound network denied by default. Optional cloud integrations stay disabled unless separately authorized.
- Never display the label `FREE AND OPERATIONAL` until the isolated runtime test passes and the relevant software/model/dependency licenses and resource costs have been recorded.

Cloud compute, storage, bandwidth, and local hardware are resource costs even when the software itself is free.

## Non-negotiable controls

- Never run third-party install scripts on the API host.
- Never mount the host Docker socket into untrusted workloads.
- Never run candidate code as root or with broad cloud credentials.
- Pin repository revisions, base images, package versions, and model artifacts.
- Scan source, dependencies, container images, and generated artifacts.
- Use isolated ephemeral workers and execution sandboxes with default-deny network policy.
- Apply CPU, memory, storage, GPU, process, concurrency, and wall-clock limits.
- Require explicit approval for privileged permissions, external network access, paid APIs, and costly GPU workloads.
- Bind every approval to a verified immutable source commit; never treat approval as transferable to a different revision.
- Store secrets in a secret manager; inject short-lived scoped references at runtime.
- Log security-relevant events without logging credentials or sensitive payloads.
- Provide disable, revoke, and rollback controls.

## Public repository handling

This GitHub repository is public. Do not commit:
- API keys, tokens, passwords, cookies, private keys, signing material;
- internal service URLs that are not intended to be public;
- customer data, private logs, or unredacted execution inputs;
- production environment files or database dumps.

Use automated secret scanning and dependency/security alerts on GitHub. Review changes to workflow permissions and third-party GitHub Actions.

## Authentication and authorization

Administrative writes and audit-event reads require `X-Omega-Admin-Key` whenever `OMEGA_HUB_ADMIN_API_KEY` is configured. Set `OMEGA_HUB_ENV=production` to fail closed: if the key is missing, administrative operations return HTTP 503. In local development, an unset key leaves these routes open for development convenience; never deploy that mode publicly. This shared administrator key is not a substitute for user identities, role-based authorization, or scoped consumer tokens. Before public deployment:
- configure a high-entropy `OMEGA_HUB_ADMIN_API_KEY` through the deployment secret manager and set `OMEGA_HUB_ENV=production`;
- authenticate every caller;
- authorize by principal, capability, operation, and resource;
- use separate roles for discovery, review, installation approval, administration, and execution;
- apply rate limits and request-size limits;
- protect administrative actions with strong authentication and audit;
- use TLS and rotate credentials.

## Website automation boundaries

Browser-based capabilities must respect site terms, authentication, authorization, and user consent. CAPTCHA and MFA are not to be bypassed. The system must not assume all sites expose stable layouts or support every browser API.

## Incident response

Every capability must be disableable without deleting its audit history. Preserve relevant logs, revoke credentials, stop affected jobs, identify impacted consumers, and rebuild from a known-good pinned artifact.
