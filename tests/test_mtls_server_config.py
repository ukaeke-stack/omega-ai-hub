import ssl

from worker import run_mtls_api


def test_mtls_server_requires_client_certificate(monkeypatch, tmp_path):
    cert = tmp_path / "server.pem"
    key = tmp_path / "server.key"
    ca = tmp_path / "worker-ca.pem"
    for path in (cert, key, ca):
        path.write_text("test")
    key.chmod(0o600)
    monkeypatch.setenv("OMEGA_MTLS_SERVER_CERT_FILE", str(cert))
    monkeypatch.setenv("OMEGA_MTLS_SERVER_KEY_FILE", str(key))
    monkeypatch.setenv("OMEGA_WORKER_CA_CERT_FILE", str(ca))
    seen = {}
    monkeypatch.setattr(run_mtls_api.uvicorn, "run",
                        lambda app, **kwargs: seen.update(app=app, **kwargs))
    run_mtls_api.main()
    assert seen["ssl_cert_reqs"] == ssl.CERT_REQUIRED
    assert seen["ssl_ca_certs"] == str(ca)
    assert seen["ssl_certfile"] == str(cert)
    assert seen["ssl_keyfile"] == str(key)
    assert seen["http"] is run_mtls_api.OMEGAMTLSHttpToolsProtocol
    assert seen["proxy_headers"] is False
    assert seen["forwarded_allow_ips"] == ""
