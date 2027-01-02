# Worker job security-contract validator

**Status:** pure validation helper only. It is not an HTTP worker API, job dispatcher, sandbox, or network firewall.

## What was added

`worker/job_authentication.py` validates the complete Draft 2020-12 worker-job schema and verifies an Ed25519 signature over deterministic canonical JSON bytes. Trusted public keys can be supplied through `worker/trusted_keyring.py`, which enforces key validity windows, explicit revocation, and unique key IDs; the keyring is caller-provisioned and is not itself a persistent key-management service. Signatures are domain-separated and cryptographically bind the selected key ID as well as the canonical job payload; unknown keys, invalid signatures, duplicate JSON keys, extra envelope fields, non-JSON values, and schema violations fail closed. `verify_signed_worker_job_json` is the strict raw-JSON entry point.

`worker/job_pipeline.py` composes the stages in order: strict signed-envelope/schema verification, security-contract validation, archive digest and structure verification, one-time replay consumption, safe extraction, and post-extraction `SNAPSHOT-MANIFEST.json` verification. The manifest verifier checks the signed job's upstream repository and commit, the expected MIT licence digest, the frozen source inventory count/byte total, and every listed file's size and SHA-256 using no-follow file descriptors. It returns a prepared source path and evidence metadata only; it does not launch a process. A failed extraction leaves the job ID consumed, deliberately requiring a newly issued job ID rather than retrying a partial workspace.

`worker/archive_extraction.py` re-verifies the exact archive bytes and then extracts into a caller-provided existing disposable directory using descriptor-relative `openat`-style operations, walking every destination path component with `O_NOFOLLOW`, exclusive root/file creation, and fixed restrictive modes (files 0600, directories 0700). It refuses overwrite, symlink destinations, and unsupported member types. It does not execute content, enforce disk quotas, create a sandbox, or clean partial output after failure; the caller must discard the entire disposable workspace.

`worker/job_replay.py` adds an atomic SQLite uniqueness ledger for authenticated job IDs. `consume_worker_job_once` uses `BEGIN IMMEDIATE` and a primary-key constraint to reject concurrent or repeated consumption, recording the signing key ID and canonical payload digest. The caller must provision a durable, access-controlled SQLite database and apply retention/backup policy; the tests use in-memory SQLite only.

`worker/job_contract.py` composes the security-critical checks that otherwise risk being applied independently:

- canonical lowercase UUID job identity, timezone-aware issue/expiry timestamps, expiry enforcement, a 30-second future-issue clock-skew bound, and a maximum 24-hour job lifetime;
- full-format lowercase source and vault commit identifiers;
- exact `owner/name` vault repository shape;
- SHA-256 archive digest format, verified against the actual compressed archive bytes by `worker/archive_verification.py`;
- bounded gzip-tar inventory checks rejecting traversal, absolute/drive paths, duplicate entries, links, special files, multiple roots, and compressed/unpacked size or member-count excesses;
- mandatory `upstream_sync=false`;
- read-only source build flag;
- complete, exact isolation policy flag set, all enabled;
- deny-by-default worker egress policy, including HTTPS-only, exact host:port allowlist, DNS pinning per redirect, non-global address rejection, disabled proxies, response cap, and independent firewall requirement.

The function returns a normalized immutable contract object only after every check passes. Its clock is injectable for deterministic tests; production callers must pass a trusted UTC clock and still authenticate the issuer. It rejects missing or extra isolation flags and delegates network-policy validation to `worker/egress_policy.py`.

## Important limits

This helper does **not**:

- validate the complete `worker-job-v1.schema.json` document;
- persist, distribute, rotate, or revoke trusted keys across deployments; the caller must securely provision the keyring and ensure the replay ledger is durable and protected;
- authenticate the worker transport or prove the trusted public-key registry itself is securely provisioned;
- prove that a digest-matching archive corresponds to the claimed Git commit; extraction is only safe materialization of the verified bytes, not provenance proof;
- resolve DNS, open sockets, enforce redirect behavior, or install firewall rules;
- provision an ephemeral VM, prevent cloud metadata access, or destroy a worker;
- execute an Agent Reach operation.

A future worker API must first verify the Ed25519 signed envelope against a securely provisioned trusted-key registry, validate the full JSON Schema (the authentication helper performs this validation), apply durable replay/revocation checks, call this security-contract validator, verify source/archive provenance, materialize only inside a fresh disposable workspace using `worker/archive_extraction.py`, then launch only an approved immutable worker image inside an independently enforced VM/network boundary. Failure at any stage must reject the job before execution.

## Tests

`tests/test_worker_job_pipeline.py` verifies the pre-execution sequence, snapshot source identity and per-file hash checks, confirms archive-digest failures happen before replay consumption or writes, confirms replay blocks a second extraction, and confirms invalid signatures fail before state changes.

`tests/test_worker_job_replay.py` covers first-use consumption, duplicate rejection, identity mismatch, expiry, and invalid clocks. Its in-memory database tests prove transaction logic, not deployment durability.

`tests/test_worker_trusted_keyring.py` covers active-key verification, expired/not-yet-valid/revoked keys, duplicate and unknown key IDs, naive clocks, and key-ID substitution attacks.

`tests/test_worker_job_authentication.py` covers Ed25519 signature verification, tamper detection, unknown keys, strict schema failures, duplicate JSON keys, malformed envelopes, and non-JSON payload rejection. Test keys are generated ephemerally and are not production credentials.

`tests/test_worker_archive_extraction.py` covers safe nested extraction, restrictive file modes, refusing an existing root, refusing symlink destinations, refusing mismatched verification records, and rejecting link-bearing archives before writing.

`tests/test_worker_archive_verification.py` covers digest mismatch, path traversal, absolute/drive paths, duplicate entries, links, multiple roots, and archive/member/unpacked-size limits. It does not extract or execute archive content.

`tests/test_worker_job_contract.py` covers a valid read-only envelope, UUID/timestamp/expiry boundaries, and negative cases for malformed commits, repository traversal, invalid archive digest, upstream sync, writable source, weakened isolation flags, unexpected flags, and weakened egress policy.

CI must pass on the final branch head before this helper is treated as verified. Even then, the evidence is unit-test evidence only, not runtime isolation evidence.
