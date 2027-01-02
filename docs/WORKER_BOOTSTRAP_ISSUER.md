# GitHub Actions worker bootstrap issuer

`worker/bootstrap_issuer.py` composes the verified OIDC exchange, one-time
replay consumption, short-lived certificate issuance and worker-registry
registration into one trusted-process operation.

The bootstrap grant is accepted only after signature verification, exact
repository/workflow policy validation and replay consumption. The worker ID is
derived from the verified workflow run and attempt. The initial registered
capability allowlist is hard-coded to `public-web-github-read`; browser,
video, finance and other packs are not granted. The certificate is issued
with the requested configured pool in its CA-controlled SPIFFE SAN.

Replay is consumed before certificate issuance and registry registration. If
later steps fail, the workflow attempt remains burned and must be retried as a
new GitHub Actions run. Registry writes are transactional. The CA private key
must be injected into this issuer from an external secret manager or protected
runtime mount; this repository does not contain a CA key or implement key
storage/rotation.

This is an issuer orchestration function, not an HTTP service. It is not wired
to a public route or a GitHub workflow. The SQLite replay/registry store is
single-node only. Do not expose it to the public internet or use it across
multiple issuer instances.
