from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from worker.certificate_issuer import (
    WorkerCertificateIssuanceError,
    issue_worker_certificate,
)


NOW = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)


def authority():
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OMEGA Worker Test CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before((NOW - timedelta(days=1)).replace(tzinfo=None))
        .not_valid_after((NOW + timedelta(days=365)).replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


def request(worker_id="omega-worker-01"):
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, worker_id)]))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.UniformResourceIdentifier(f"spiffe://omega/worker/{worker_id}")
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM), key


def test_issue_worker_certificate_binds_identity_and_short_lifetime():
    ca_cert, ca_key = authority()
    csr_pem, worker_key = request()
    issued = issue_worker_certificate(csr_pem, ca_cert, ca_key, "omega-worker-01", now=NOW)
    cert = x509.load_pem_x509_certificate(issued.certificate_pem)
    cert.verify_directly_issued_by(x509.load_pem_x509_certificate(ca_cert))
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "omega-worker-01"
    assert cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value == x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH])
    assert issued.not_after - issued.not_before == timedelta(minutes=15)
    assert issued.fingerprint_sha256 == cert.fingerprint(hashes.SHA256()).hex()
    assert cert.public_key().public_numbers() == worker_key.public_key().public_numbers()


def test_reject_worker_id_mismatch_and_bad_csr():
    ca_cert, ca_key = authority()
    csr_pem, _ = request()
    with pytest.raises(WorkerCertificateIssuanceError, match="common name"):
        issue_worker_certificate(csr_pem, ca_cert, ca_key, "different-worker", now=NOW)
    with pytest.raises(WorkerCertificateIssuanceError, match="invalid"):
        issue_worker_certificate(b"not a CSR", ca_cert, ca_key, "omega-worker-01", now=NOW)


def test_reject_ca_key_mismatch_and_expired_ca():
    ca_cert, ca_key = authority()
    other_cert, other_key = authority()
    csr_pem, _ = request()
    with pytest.raises(WorkerCertificateIssuanceError, match="does not match"):
        issue_worker_certificate(csr_pem, ca_cert, other_key, "omega-worker-01", now=NOW)
    with pytest.raises(WorkerCertificateIssuanceError, match="not currently valid"):
        issue_worker_certificate(csr_pem, ca_cert, ca_key, "omega-worker-01", now=NOW + timedelta(days=400))


def test_reject_wrong_worker_uri_san():
    ca_cert, ca_key = authority()
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "omega-worker-01")]))
        .add_extension(x509.SubjectAlternativeName([
            x509.UniformResourceIdentifier("spiffe://omega/worker/other")
        ]), critical=False)
        .sign(key, hashes.SHA256())
    )
    with pytest.raises(WorkerCertificateIssuanceError, match="URI SAN"):
        issue_worker_certificate(
            csr.public_bytes(serialization.Encoding.PEM),
            ca_cert, ca_key, "omega-worker-01", now=NOW,
        )
