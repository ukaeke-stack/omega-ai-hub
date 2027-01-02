"""Exercise real TLS handshakes and prove the ASGI peer identity is transport-derived."""
from __future__ import annotations

import json
import socket
from ipaddress import ip_address
import threading
import time
from datetime import datetime, timedelta, timezone

import httpx
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from worker.uvicorn_mtls_protocol import OMEGAMTLSHttpToolsProtocol


def _pem_key(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _certificate(*, subject, issuer, public_key, signer, now, san, eku, ca=False):
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before((now - timedelta(minutes=1)).replace(tzinfo=None))
        .not_valid_after((now + timedelta(hours=1)).replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
        .add_extension(x509.SubjectAlternativeName([san]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=ca,
                crl_sign=ca, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(signer, hashes.SHA256())
    )


def test_real_mtls_peer_certificate_reaches_asgi_tls_extension(tmp_path):
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OMEGA test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before((now - timedelta(minutes=1)).replace(tzinfo=None))
        .not_valid_after((now + timedelta(hours=2)).replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)

    server_key = ec.generate_private_key(ec.SECP256R1())
    server_cert = _certificate(
        subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]),
        issuer=ca_name, public_key=server_key.public_key(), signer=ca_key, now=now,
        san=x509.IPAddress(ip_address("127.0.0.1")), eku=ExtendedKeyUsageOID.SERVER_AUTH,
    )
    client_key = ec.generate_private_key(ec.SECP256R1())
    client_cert = _certificate(
        subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "omega-worker-test")]),
        issuer=ca_name, public_key=client_key.public_key(), signer=ca_key, now=now,
        san=x509.UniformResourceIdentifier("spiffe://omega.ai/worker/omega-worker-test/pool/ci-ephemeral"),
        eku=ExtendedKeyUsageOID.CLIENT_AUTH,
    )

    server_cert_path = tmp_path / "server.crt"
    server_key_path = tmp_path / "server.key"
    client_cert_path = tmp_path / "client.crt"
    client_key_path = tmp_path / "client.key"
    ca_path = tmp_path / "ca.crt"
    server_cert_path.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
    server_key_path.write_bytes(_pem_key(server_key))
    client_cert_path.write_bytes(client_cert.public_bytes(serialization.Encoding.PEM))
    client_key_path.write_bytes(_pem_key(client_key))
    ca_path.write_bytes(ca_pem)
    for path in (server_key_path, client_key_path):
        path.chmod(0o600)

    async def app(scope, receive, send):
        if scope["type"] != "http":
            return
        tls = scope.get("extensions", {}).get("tls", {})
        headers = dict(scope.get("headers", []))
        body = json.dumps({
            "scheme": scope.get("scheme"),
            "peer": tls.get("client_cert_chain", [None])[0],
            "error": tls.get("client_cert_error"),
            "forged_header": headers.get(b"x-client-cert", b"").decode(),
        }).encode()
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        port = listener.getsockname()[1]
        config = uvicorn.Config(
            app, log_level="warning", lifespan="off",
            ssl_certfile=str(server_cert_path), ssl_keyfile=str(server_key_path),
            ssl_ca_certs=str(ca_path), ssl_cert_reqs=2,
            http=OMEGAMTLSHttpToolsProtocol,
        )
        class ThreadedTestServer(uvicorn.Server):
            def install_signal_handlers(self):
                return None

        server = ThreadedTestServer(config)
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 5
            response = None
            while time.monotonic() < deadline and not server.started:
                time.sleep(0.01)
            assert server.started, "mTLS test server failed to start"
            while time.monotonic() < deadline:
                try:
                    with httpx.Client(
                        verify=str(ca_path), cert=(str(client_cert_path), str(client_key_path)),
                        trust_env=False, timeout=1,
                    ) as client:
                        response = client.get(
                            f"https://127.0.0.1:{port}/peer",
                            headers={"x-client-cert": "attacker-controlled"},
                        )
                    break
                except (httpx.ConnectError, httpx.ReadError, httpx.RemoteProtocolError):
                    time.sleep(0.05)
            assert response is not None, "mTLS test server did not become ready"
            assert response.status_code == 200, response.text
            body = response.json()
            assert body["scheme"] == "https"
            assert body["error"] is None
            assert body["peer"] == client_cert.public_bytes(serialization.Encoding.PEM).decode()
            assert body["peer"] != body["forged_header"]
        finally:
            server.should_exit = True
            thread.join(timeout=5)
            assert not thread.is_alive(), "mTLS test server did not stop"
