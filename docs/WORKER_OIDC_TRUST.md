# GitHub Actions OIDC trust design for OMEGA workers

**Status:** partial implementation — JWT verification and fixed-origin discovery/JWKS retrieval are implemented and CI-tested; no issuer service, worker authentication, or execution is enabled.

## Purpose and boundary

GitHub Actions OIDC may authenticate a specific GitHub-hosted workflow job to a future OMEGA issuer. It does not itself provide a worker API, mTLS, a certificate authority, a sandbox, durable worker hosting, or an egress firewall.

The only permitted future use in this design is exchanging a short-lived, verified workflow identity for a short-lived bootstrap credential and then an ephemeral worker certificate. The workflow job must never receive a long-lived signing key or a reusable production secret.

## Trust anchors

- OIDC issuer: `https://token.actions.githubusercontent.com`.
- OMEGA must configure a dedicated, non-default audience, for example `urn:omega-ai-hub:worker-bootstrap:v1`. The exact value must be configured in both the issuer and the workflow request; the GitHub default audience is not accepted.
- Repository identity is pinned by numeric identifiers, not names alone:
  - repository ID: `1520543274`
  - owner ID: `337193367`
  - repository: `ukaeke-stack/omega-ai-hub`
- The only permitted source branch for a future production worker workflow is `refs/heads/main`. Pull-request refs, forks, tags, arbitrary branches, and untrusted dispatch inputs are denied.
- The exact trusted workflow path and its reviewed commit SHA must be pinned in issuer configuration before any token can be accepted. These values are intentionally unset here; no workflow has been approved as a worker identity source.

GitHub documents that OIDC tokens carry issuer, audience, subject, repository IDs, run metadata and workflow references. Newer repositories may use immutable owner/repository IDs in the default subject format, while older repositories can retain the legacy format unless opted in. Therefore OMEGA must validate numeric ID claims and the exact configured subject/workflow claims rather than parse a repository name from `sub` and assume it is immutable.

## Implemented discovery and JWKS retrieval

`worker/github_oidc_jwks.py` now provides a fixed-origin retrieval client:
- OIDC discovery and JWKS are fetched only from `token.actions.githubusercontent.com`.
- DNS answers are checked for public routability and the selected address is pinned for the HTTPS connection while TLS hostname verification remains enabled.
- Redirects, ambient proxy use, compressed responses, oversized bodies, malformed content lengths, invalid JSON and off-origin JWKS URIs are rejected.
- Cache lifetimes are bounded by the shorter advertised `max-age`; zero-age responses are not cached and expired keys are never used as a fallback.
- Unknown signing key IDs trigger one forced refresh; other signature or claim failures do not trigger refresh.
- Cache results are copied before returning so callers cannot mutate the cache's stored JWKS.
- Adversarial tests cover DNS answer rejection, redirect rejection, response bounds, cache expiry, key rotation retry, malformed discovery ports and cache mutation isolation.

The component has passed repository CI tests and a credential-free GitHub Actions live compatibility workflow. That workflow fetched the live discovery document and four public signing keys through the pinned transport, with no token or credentials. GitHub returned zero cache lifetime, so the client did not cache the response. This verifies public endpoint compatibility only; it does not authenticate a workflow token or issue a certificate.

## Token verification requirements

The code in `worker/github_oidc_jwt.py` now verifies compact RS256 JWT signatures
against a caller-supplied JWKS, rejects malformed/duplicate JSON keys, unsafe
JOSE headers, ambiguous key IDs, weak RSA keys and wrong issuers. It does not
fetch discovery metadata or JWKS, so the caller must provide keys obtained from
the exact pinned GitHub OIDC origin using a fresh, TLS-verified,
redirect-disabled transport. The verifier does not itself enforce JWKS cache
freshness or durable token replay protection. The public
`verify_and_validate_github_oidc_token` entry point composes signature verification
first and exact identity/audience/workflow/time policy second, reducing the risk
of accidentally treating decoded but unsigned claims as authenticated. Unit tests are in
`tests/test_github_oidc_jwt.py` and `tests/test_github_oidc_policy.py`.

A future cryptographic verifier must:

1. Fetch OIDC discovery metadata and JWKS only from the exact HTTPS origin `token.actions.githubusercontent.com`, with TLS verification, strict response-size and timeout bounds, no ambient proxy, and no redirects to another host.
2. Validate the JWT signature against a currently valid JWKS key selected by `kid`; accept only the explicitly configured asymmetric algorithm (initial proposal: RS256). Reject `none`, algorithm substitution, unknown keys, malformed JOSE headers, duplicate JSON keys, and unsupported critical headers.
3. Require exact `iss` and exact singleton `aud`; reject missing, multi-valued, or unexpected audiences.
4. Validate `exp`, `nbf`, and `iat` with a small explicit clock-skew allowance (maximum 30 seconds), and impose a maximum token age.
5. Require exact `repository_id`, `repository_owner_id`, repository visibility, `ref`, `event_name`, `workflow_ref`, `workflow_sha`, and `job_workflow_ref` / `job_workflow_sha` where present and configured. Do not accept a claim merely because it is present.
6. Bind the resulting identity to `run_id`, `run_attempt`, `run_number`, `sha`, `actor_id`, and `jti` for audit and replay control. Treat actor identity as metadata, not a substitute for repository/workflow authorization.
7. Atomically consume the verified token `jti` and persist a separate run-attempt fence derived from issuer, audience, repository ID, run ID, and run attempt. A repeated token or second bootstrap credential for the same workflow attempt is rejected. The implementation is SQLite single-node only.
8. Fail closed on missing claims, issuer metadata failure, stale JWKS, key ambiguity, replay-store failure, or configuration drift.

`worker/github_oidc_replay.py` and `worker/github_oidc_exchange.py` implement the SQLite one-time replay fence and verify-before-consume composition. Migration v4 creates the replay tables. `worker/certificate_authority.py` validates CSRs and issues constrained, short-lived client certificates from a verified identity. `worker/bootstrap_issuer.py` composes verification, replay consumption, certificate issuance and transactional worker registry registration. The initial worker capability allowlist contains only `public-web-github-read`. `worker/mtls_authentication.py` validates the peer certificate and checks its fingerprint, worker identity, pool and capability allowlist against the registry.

These are tested primitives and issuer orchestration, not an exposed issuer HTTP service or a configured mTLS listener. The issuer must not trust workflow-provided JSON, environment variables, request headers, a caller-supplied worker ID, or a caller-supplied certificate fingerprint as proof of GitHub identity.

## Short-lived credential exchange

If the above checks pass, the issuer may issue a one-use bootstrap grant bound to the verified workflow run and approved worker pool.

- Bootstrap grant lifetime: maximum 5 minutes.
- Worker certificate lifetime: maximum 15 minutes, non-renewable by the worker without a fresh OIDC exchange.
- Private key: generated inside the worker process after token verification; private key bytes never leave the worker process and are never returned by the issuer.
- Certificate: binds an OMEGA-assigned worker identity in a constrained SAN URI and approved pool; the issuer controls all SAN and key-usage fields.
- Certificate issuance must be logged with issuer key ID, repository/workflow identity, run ID/attempt, worker pool, certificate fingerprint, validity interval, and policy version. Do not log the raw OIDC JWT, bootstrap grant, or private key.
- The worker must present the certificate over an actual mTLS connection. The server derives identity only from the successfully verified TLS peer certificate, validates its chain, SAN, key usage, validity and revocation state, then maps it to the registry. Headers and JSON fields cannot override this identity.

A GitHub OIDC token authenticates a workflow job to the issuer; it is not itself a client certificate and must never be treated as mTLS.

## Workflow policy

- The worker workflow must be a protected, reviewed workflow on `main`, with required review and branch protection.
- Grant `id-token: write` only to the single job that needs to request the OIDC token. Keep `contents: read` and all other permissions at the minimum required.
- Never grant OIDC permission to pull-request jobs, fork workflows, general CI test jobs, or unreviewed reusable workflows.
- Pin third-party actions to full commit SHAs. Do not run mutable action tags with identity issuance permissions.
- Do not expose the OIDC token to build scripts, untrusted dependencies, test fixtures, or user-controlled command inputs.
- The workflow must not receive any long-lived issuer signing key, CA key, API token, or database credential.

## Required server-side infrastructure

This design cannot be activated with GitHub Actions alone. Before implementation, OMEGA needs:

1. A continuously available issuer endpoint with durable, atomic replay protection.
2. A protected issuer signing key (preferably hardware-backed or managed KMS; a key stored in a workflow secret is not acceptable).
3. A real CA / certificate issuance and rotation process.
4. A TLS termination boundary configured for mandatory client certificate verification, with trusted certificate identity propagated from the TLS stack and spoofable forwarding headers stripped.
5. A durable multi-host PostgreSQL registry and lease store before multiple worker hosts are used.
6. A disposable worker sandbox with no host mounts, no Docker socket, non-root execution, cloud-metadata isolation, resource limits, and deny-by-default network egress.
7. End-to-end tests for issuer/JWKS rotation, token signature and claim failures, replay, expired and revoked certificates, SAN/key-usage validation, proxy-header spoofing, cross-pool access, cancellation, and audit events.

The current SQLite registry and lease code are single-node primitives and do not satisfy these requirements. GitHub-hosted Actions runners are ephemeral CI machines, not a permanent OMEGA control plane or worker service.

## Activation gates

No issuer endpoint, `id-token: write` permission, certificate issuance, mTLS listener, worker API, or job execution is enabled by this document. The capability remains disabled until the infrastructure above exists, the full trust boundary is tested, and the user explicitly approves activation.

## References

- GitHub Actions OIDC reference: https://docs.github.com/en/actions/reference/security/oidc
- GitHub Actions OIDC concepts: https://docs.github.com/en/actions/concepts/security/openid-connect
