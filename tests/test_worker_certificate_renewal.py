import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.migrations import migrate_database
from worker.api import CertificateRenewal, renew_worker_certificate
from worker.identity_registry import RegisteredWorker, register_worker, register_worker_certificate


NOW = datetime.now(timezone.utc)


def ca_material():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OMEGA test CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before((NOW - timedelta(days=1)).replace(tzinfo=None))
        .not_valid_after((NOW + timedelta(days=365)).replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    )


def worker_csr():
    worker_id = "omega-worker-01"
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, worker_id)]))
        .add_extension(x509.SubjectAlternativeName([
            x509.UniformResourceIdentifier(f"spiffe://omega/worker/{worker_id}")
        ]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def test_authenticated_worker_can_rotate_certificate(monkeypatch, tmp_path):
    import worker.api as api

    db_path = tmp_path / "omega.db"
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    migrate_database(connection)
    register_worker(connection, "omega-worker-01", "ci-ephemeral",
                    ["public-web-github-read"], "test", now=NOW)
    register_worker_certificate(
        connection, "omega-worker-01", "a" * 64,
        NOW - timedelta(minutes=10), NOW + timedelta(minutes=4), now=NOW,
    )
    connection.commit()
    connection.close()

    ca_cert, ca_key = ca_material()
    ca_key_path = tmp_path / "ca.key"
    ca_key_path.write_bytes(ca_key)
    ca_key_path.chmod(0o600)
    monkeypatch.setenv("OMEGA_WORKER_CA_PRIVATE_KEY_FILE", str(ca_key_path))
    monkeypatch.setattr(api, "_load_ca", lambda: ca_cert)
    def connect_test_db():
        connection = sqlite3.connect(db_path)
        connection.row_factory = sqlite3.Row
        return connection
    monkeypatch.setattr(api, "_connect", connect_test_db)
    worker = RegisteredWorker(
        worker_id="omega-worker-01", pool="ci-ephemeral", status="active",
        allowed_capability_packs=("public-web-github-read",),
        certificate_sha256="a" * 64,
        certificate_not_before=(NOW - timedelta(minutes=10)).isoformat(),
        certificate_not_after=(NOW + timedelta(minutes=4)).isoformat(),
    )
    monkeypatch.setattr(api, "_current_worker", lambda request: (b"verified-peer", worker))

    response = renew_worker_certificate(
        CertificateRenewal(csr_pem=worker_csr().decode("ascii")),
        request=object(),
    )
    cert = x509.load_pem_x509_certificate(response["certificate_pem"].encode("ascii"))
    cert.verify_directly_issued_by(x509.load_pem_x509_certificate(ca_cert))
    assert response["fingerprint_sha256"] == cert.fingerprint(hashes.SHA256()).hex()
    check = sqlite3.connect(db_path)
    row = check.execute(
        "SELECT worker_id FROM omega_worker_certificates WHERE fingerprint_sha256=?",
        (response["fingerprint_sha256"],),
    ).fetchone()
    check.close()
    assert row == ("omega-worker-01",)
    rotated_worker = RegisteredWorker(
        worker_id="omega-worker-01", pool="ci-ephemeral", status="active",
        allowed_capability_packs=("public-web-github-read",),
        certificate_sha256=response["fingerprint_sha256"],
        certificate_not_before=response["not_before"],
        certificate_not_after=response["not_after"],
    )
    monkeypatch.setattr(api, "_current_worker", lambda request: (b"new-verified-peer", rotated_worker))
    activated = api.activate_worker_certificate(object())
    assert activated["superseded_certificates_revoked"] == 1
    check = sqlite3.connect(db_path)
    old_status = check.execute(
        "SELECT status FROM omega_worker_certificates WHERE fingerprint_sha256=?",
        ("a" * 64,),
    ).fetchone()[0]
    check.close()
    assert old_status == "revoked"


def test_certificate_renewal_is_rejected_before_rotation_window(monkeypatch):
    import worker.api as api
    from fastapi import HTTPException

    worker = RegisteredWorker(
        worker_id="omega-worker-01", pool="ci-ephemeral", status="active",
        allowed_capability_packs=("public-web-github-read",),
        certificate_sha256="a" * 64,
        certificate_not_before=NOW.isoformat(),
        certificate_not_after=(NOW + timedelta(minutes=14)).isoformat(),
    )
    monkeypatch.setattr(api, "_current_worker", lambda request: (b"verified-peer", worker))
    with pytest.raises(HTTPException) as exc:
        renew_worker_certificate(CertificateRenewal(csr_pem=worker_csr().decode("ascii")), object())
    assert exc.value.status_code == 409
