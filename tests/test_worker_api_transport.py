from starlette.requests import Request
from fastapi import HTTPException

from worker.api import _peer_certificate


def request_with_scope(scope):
    return Request({"type": "http", "method": "GET", "path": "/v1/identity",
                    "headers": [(b"x-client-cert", b"forged")], "query_string": b"",
                    "server": ("test", 8443), "client": ("127.0.0.1", 1234),
                    "scheme": "https", "http_version": "1.1", **scope})


def test_peer_certificate_comes_only_from_asgi_tls_extension():
    cert = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----"
    request = request_with_scope({"extensions": {"tls": {
        "client_cert_chain": (cert,), "client_cert_error": None,
    }}})
    assert _peer_certificate(request) == cert.encode("ascii")


def test_forwarded_certificate_header_is_never_trusted():
    request = request_with_scope({})
    try:
        _peer_certificate(request)
    except HTTPException as exc:
        assert exc.status_code == 401
    else:
        raise AssertionError("Header-only certificate must be rejected")


def test_missing_or_multiple_peer_certificates_are_rejected():
    for chain in ((), ("cert-one", "cert-two")):
        request = request_with_scope({"extensions": {"tls": {
            "client_cert_chain": chain, "client_cert_error": None,
        }}})
        try:
            _peer_certificate(request)
        except HTTPException as exc:
            assert exc.status_code == 401
        else:
            raise AssertionError("Invalid certificate chain must be rejected")
