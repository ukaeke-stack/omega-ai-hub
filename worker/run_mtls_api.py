"""Launch the dedicated worker API with mandatory mutual TLS."""
from __future__ import annotations

import os
import ssl
from pathlib import Path

import uvicorn

from worker.uvicorn_mtls_protocol import OMEGAMTLSHttpToolsProtocol


def main() -> None:
    cert = Path(os.environ["OMEGA_MTLS_SERVER_CERT_FILE"])
    key = Path(os.environ["OMEGA_MTLS_SERVER_KEY_FILE"])
    ca = Path(os.environ["OMEGA_WORKER_CA_CERT_FILE"])
    for name, path in (("server certificate", cert), ("server private key", key), ("worker CA", ca)):
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"Required {name} file is missing or unsafe")
    if os.name == "posix" and key.stat().st_mode & 0o077:
        raise SystemExit("Worker API server private key permissions must be owner-only")
    uvicorn.run(
        "worker.api:app",
        host=os.getenv("OMEGA_WORKER_API_HOST", "0.0.0.0"),
        port=int(os.getenv("OMEGA_WORKER_API_PORT", "8443")),
        http=OMEGAMTLSHttpToolsProtocol,
        ssl_certfile=str(cert),
        ssl_keyfile=str(key),
        ssl_ca_certs=str(ca),
        ssl_cert_reqs=ssl.CERT_REQUIRED,
        proxy_headers=False,
        forwarded_allow_ips="",
        access_log=False,
        workers=1,
    )


if __name__ == "__main__":
    main()
