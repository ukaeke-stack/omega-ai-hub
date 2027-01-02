import ssl
from types import SimpleNamespace

from worker.uvicorn_mtls_protocol import OMEGAMTLSHttpToolsProtocol


class FakeTransport:
    def __init__(self, ssl_object):
        self.ssl_object = ssl_object

    def get_extra_info(self, name):
        return self.ssl_object if name == "ssl_object" else None


class FakeSSL:
    def getpeercert(self, *, binary_form):
        assert binary_form is True
        return b"DER-CERTIFICATE"


def test_protocol_adds_actual_tls_peer_certificate_to_scope(monkeypatch):
    protocol = object.__new__(OMEGAMTLSHttpToolsProtocol)
    protocol.transport = FakeTransport(FakeSSL())
    protocol.scope = {}
    monkeypatch.setattr(
        "uvicorn.protocols.http.httptools_impl.HttpToolsProtocol.on_headers_complete",
        lambda self: setattr(self, "scope", {}),
    )
    monkeypatch.setattr(ssl, "DER_cert_to_PEM_cert", lambda value: "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----")
    protocol.on_headers_complete()
    assert protocol.scope["extensions"]["tls"]["client_cert_chain"][0].startswith(
        "-----BEGIN CERTIFICATE-----"
    )
    assert protocol.scope["extensions"]["tls"]["client_cert_error"] is None


def test_protocol_does_not_create_peer_extension_without_tls(monkeypatch):
    protocol = object.__new__(OMEGAMTLSHttpToolsProtocol)
    protocol.transport = FakeTransport(None)
    monkeypatch.setattr(
        "uvicorn.protocols.http.httptools_impl.HttpToolsProtocol.on_headers_complete",
        lambda self: setattr(self, "scope", {}),
    )
    protocol.on_headers_complete()
    assert "extensions" not in protocol.scope
