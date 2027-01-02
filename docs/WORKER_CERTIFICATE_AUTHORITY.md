# OMEGA worker certificate authority primitives

`worker/certificate_authority.py` implements cryptographic primitives for
short-lived worker client certificates:

- Accepts only a `VerifiedGitHubWorkflowIdentity` produced by the existing
  signature-and-claim verifier; derives worker identity from verified run ID
  and attempt rather than request input.
- Validates a CSR signature and permits RSA keys of at least 2048 bits or
  P-256/P-384 EC keys.
- Checks that the configured signing certificate is a CA with keyCertSign and
  that its public key matches the supplied private key.
- Issues a maximum-15-minute client certificate with CA-controlled SPIFFE URI,
  digitalSignature key usage and clientAuth EKU.
- Verifies the direct CA signature, CA and leaf validity, constrained SPIFFE
  identity, subject consistency, basic constraints, key usage and clientAuth
  EKU. Supports directly trusted RSA or EC root CAs; intermediate chains and non-RSA/EC root signing keys are rejected.

The CA private key is supplied to the trusted issuer process as bytes; this
module does not store it, expose it over an API, create a CA, or manage key
rotation. The caller must persist the certificate fingerprint in the worker
registry and enforce revocation on every authenticated request. This module
does not terminate TLS or establish an mTLS connection. Certificate-chain
validation currently supports a directly trusted issuing CA (no intermediate
chain builder or CRL/OCSP processing).
