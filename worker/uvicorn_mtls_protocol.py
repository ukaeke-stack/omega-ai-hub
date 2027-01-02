"""Uvicorn HTTP protocol that exposes the verified TLS peer certificate to ASGI.

The TLS handshake is configured with CERT_REQUIRED and a pinned OMEGA CA.
No HTTP header is used to identify the peer.
"""
from __future__ import annotations

import ssl

from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol


class OMEGAMTLSHttpToolsProtocol(HttpToolsProtocol):
    """Attach the handshake-verified leaf certificate to the ASGI TLS extension."""

    def on_headers_complete(self) -> None:
        super().on_headers_complete()
        transport = getattr(self, "transport", None)
        ssl_object = transport.get_extra_info("ssl_object") if transport is not None else None
        if ssl_object is None:
            return
        peer_der = ssl_object.getpeercert(binary_form=True)
        if not peer_der:
            return
        self.scope.setdefault("extensions", {})["tls"] = {
            "client_cert_chain": (ssl.DER_cert_to_PEM_cert(peer_der),),
            "client_cert_error": None,
        }
