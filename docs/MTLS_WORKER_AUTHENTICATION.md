# mTLS worker peer authentication

`worker/mtls_authentication.py` composes cryptographic peer-certificate
verification with the worker registry. It accepts only the actual DER/PEM
certificate bytes obtained from the TLS transport, verifies the CA signature,
validity, constrained SPIFFE identity, clientAuth EKU and key usage, then
requires the certificate fingerprint to resolve to an active, non-revoked
registry record. It also enforces worker ID, pool and capability-pack binding.

This helper deliberately has no HTTP-header or JSON fallback. A TLS terminator
must provide the peer certificate through a trusted in-process transport
boundary. A reverse proxy deployment must authenticate the proxy itself and
strip all externally supplied identity headers before adding any internal
identity context. The current FastAPI/Uvicorn application does not yet expose
this helper as a worker API, and no listener has been configured for mandatory
client certificates.
