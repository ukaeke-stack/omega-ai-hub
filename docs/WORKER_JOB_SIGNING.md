# OMEGA worker job signing

`worker/job_signing.py` implements the control-plane side of the signed job
contract. It accepts a caller-provisioned Ed25519 private key, validates the
complete worker-job JSON schema, signs the same domain-separated canonical
payload and key ID that the worker verifier checks, and returns a signed
envelope. Tests verify signatures with the existing worker verifier and reject
mutated payloads, unknown key IDs, invalid policy fields and non-Ed25519 keys.

The signer does not provision or persist private keys, issue jobs from database
records, or transport envelopes. Production key custody must be external to
the repository and separate from worker runtime credentials.
