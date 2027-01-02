# Authenticated worker control-plane operations

`worker/control_plane.py` composes mTLS certificate verification, registry
authorization, exact capability-pack allowlisting and lease operations.

The initial `public-web-github-read` pack can claim jobs only when their
approved vault snapshot points to `ukaeke-stack/omega-vault-agent-reach`.
The worker cannot choose a vault repository in its request. Every claim,
heartbeat, transition and cancellation acknowledgement revalidates the peer
certificate against the registry, then lease mutations additionally require
the one-time lease token and current generation. Other capability packs have
no vault mapping and are denied.

These are transport-independent service functions. They are not yet exposed
as HTTP routes. The TLS server must pass the actual client certificate from
the authenticated connection, never from an HTTP header. SQLite remains
single-node and the job claim does not yet transport a signed source archive
or signed job envelope to the worker.
