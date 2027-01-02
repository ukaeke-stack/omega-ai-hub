from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import worker.run_worker as runner
from worker.certificate_issuer import issue_worker_certificate


def test_worker_rotates_expiring_certificate_with_atomic_generation_switch(monkeypatch, tmp_path):
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OMEGA test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before((now - timedelta(days=1)).replace(tzinfo=None))
        .not_valid_after((now + timedelta(days=365)).replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_cert_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    ca_key_pem = ca_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    initial_key = ec.generate_private_key(ec.SECP256R1())
    worker_id = "omega-worker-01"
    initial_csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, worker_id)]))
        .add_extension(x509.SubjectAlternativeName([
            x509.UniformResourceIdentifier(f"spiffe://omega/worker/{worker_id}")
        ]), critical=False)
        .sign(initial_key, hashes.SHA256())
    )
    initial = issue_worker_certificate(
        initial_csr.public_bytes(serialization.Encoding.PEM),
        ca_cert_pem, ca_key_pem, worker_id, now=now,
    )
    # Shorten the initial certificate to put it inside the renewal window.
    initial_cert = x509.load_pem_x509_certificate(initial.certificate_pem)
    short_cert = (
        x509.CertificateBuilder()
        .subject_name(initial_cert.subject).issuer_name(initial_cert.issuer)
        .public_key(initial_cert.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before((now - timedelta(seconds=30)).replace(tzinfo=None))
        .not_valid_after((now + timedelta(minutes=4)).replace(tzinfo=None))
        .add_extension(initial_cert.extensions.get_extension_for_class(x509.BasicConstraints).value, critical=True)
        .add_extension(initial_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value, critical=False)
        .add_extension(initial_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value, critical=False)
        .add_extension(initial_cert.extensions.get_extension_for_class(x509.KeyUsage).value, critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    identity_dir = tmp_path / "identity"
    identity_dir.mkdir(mode=0o700)
    old_generation = identity_dir / "generation-old"
    old_generation.mkdir(mode=0o700)
    (old_generation / "client.crt").write_bytes(short_cert.public_bytes(serialization.Encoding.PEM))
    (old_generation / "client.key").write_bytes(initial_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    (identity_dir / "current").symlink_to(old_generation.name)
    ca_path = tmp_path / "ca.crt"
    ca_path.write_bytes(ca_cert_pem)
    monkeypatch.setenv("OMEGA_WORKER_CLIENT_IDENTITY_DIR", str(identity_dir))
    monkeypatch.setenv("OMEGA_WORKER_SERVER_CA_FILE", str(ca_path))

    class Response:
        def __init__(self, payload):
            self.payload = payload
        def json(self):
            return self.payload

    def fake_request(client, method, path, **kwargs):
        if path == "/v1/identity":
            return Response({"worker_id": worker_id})
        assert path == "/v1/certificates/renew"
        issued = issue_worker_certificate(
            kwargs["json"]["csr_pem"].encode("ascii"),
            ca_cert_pem, ca_key_pem, worker_id, now=datetime.now(timezone.utc),
        )
        return Response({
            "certificate_pem": issued.certificate_pem.decode("ascii"),
            "fingerprint_sha256": issued.fingerprint_sha256,
            "not_after": issued.not_after.isoformat(),
        })

    monkeypatch.setattr(runner, "_request", fake_request)
    assert runner._renew_worker_certificate(object()) is True
    target = Path(__import__("os").readlink(identity_dir / "current"))
    new_generation = identity_dir / target
    assert (new_generation / "client.crt").is_file()
    assert (new_generation / "client.key").is_file()
    new_cert = x509.load_pem_x509_certificate((new_generation / "client.crt").read_bytes())
    new_cert.verify_directly_issued_by(ca_cert)
    assert old_generation.exists()
    runner._cleanup_old_identity_generations(identity_dir)
    assert not old_generation.exists()
    assert not (identity_dir / "pending-client.key").exists()
    assert not (identity_dir / "pending-client.csr").exists()


def test_worker_does_not_rotate_certificate_outside_window(monkeypatch, tmp_path):
    identity_dir = tmp_path / "identity"
    identity_dir.mkdir()
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA")])
    ca_cert = (
        x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before((datetime.now(timezone.utc) - timedelta(days=1)).replace(tzinfo=None))
        .not_valid_after((datetime.now(timezone.utc) + timedelta(days=365)).replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    worker_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "omega-worker-01")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(ca_name)
        .public_key(worker_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before((datetime.now(timezone.utc) - timedelta(minutes=1)).replace(tzinfo=None))
        .not_valid_after((datetime.now(timezone.utc) + timedelta(minutes=12)).replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([
            x509.UniformResourceIdentifier("spiffe://omega/worker/omega-worker-01")
        ]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    generation = identity_dir / "generation-1"
    generation.mkdir()
    (generation / "client.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (generation / "client.key").write_bytes(worker_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    (identity_dir / "current").symlink_to(generation.name)
    monkeypatch.setenv("OMEGA_WORKER_CLIENT_IDENTITY_DIR", str(identity_dir))
    assert runner._renew_worker_certificate(object()) is False
