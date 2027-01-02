# Worker identity registry — implementation boundary

## Implemented

`worker/identity_registry.py` provides SQLite persistence primitives for:
- Canonical worker IDs and pool assignment.
- Per-worker allowed capability-pack identifiers.
- Individual certificate SHA-256 fingerprint registration.
- Certificate validity windows capped at 15 minutes.
- Active, suspended, and terminally revoked worker states; revoking a worker also revokes every active certificate assigned to it.
- Immediate certificate revocation and lookup fencing.
- Strict worker-ID and status-type validation at registry entry points.
- Append-only worker identity audit events protected by SQLite triggers.

The registry stores certificate fingerprints and metadata only. It never stores private keys or certificate bytes.

## Critical boundary

This is **not mTLS** and is not a certificate authority. It does not parse X.509, validate a certificate chain, check SAN or key usage, terminate TLS, or authenticate a network peer. A future trusted issuer must validate a certificate and derive its fingerprint before registering it. A future mTLS server must obtain the fingerprint from the verified TLS peer through a trusted transport boundary; it must never accept a caller-supplied fingerprint or worker ID as proof of identity.

The implementation is a local SQLite persistence primitive. It is not a multi-host registry, production revocation service, or worker API. The application applies the registry schema through migration version 3 in `app/migrations.py`. No route invokes the registry and it does not enable job execution.

## Required next gates

1. Implement a narrowly scoped certificate issuer that validates GitHub OIDC claims before issuing short-lived worker certificates; do not use long-lived CI secrets.
2. Configure an actual mTLS termination boundary and authenticated certificate identity propagation.
3. Move registry and leases to a durable transactional PostgreSQL service before multi-host use.
4. Test certificate-chain, SAN, key-usage, expiry, revocation, replay, proxy-header spoofing, and cross-pool authorization at the transport boundary.
5. Keep all execution disabled until a separately enforced disposable sandbox and deny-by-default egress policy are proven.

**Current status:** registry primitives and unit tests are added. Its schema is migration version 3 under the checksum-verified SQLite migration runner. No certificate has been issued or registered in a live environment; no mTLS endpoint exists.
