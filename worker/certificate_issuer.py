"""Issue short-lived mTLS worker certificates from the OMEGA worker CA."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from worker.identity_registry import MAX_CERTIFICATE_LIFETIME


class WorkerCertificateIssuanceError(ValueError):
    """A CSR or signing authority does not satisfy the worker certificate policy."""


@dataclass(frozen=True)
class IssuedWorkerCertificate:
    certificate_pem: bytes
    fingerprint_sha256: str
    not_before: datetime
    not_after: datetime


def issue_worker_certificate(
    csr_pem: bytes,
    ca_certificate_pem: bytes,
    ca_private_key_pem: bytes,
    worker_id: str,
    *,
    now: datetime | None = None,
) -> IssuedWorkerCertificate:
    """Sign a CSR for one registered worker for at most the registry's 15-minute TTL."""
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise WorkerCertificateIssuanceError("Current time must be timezone-aware")
    current = current.astimezone(timezone.utc)
    if not isinstance(worker_id, str) or not worker_id.isascii() or not worker_id:
        raise WorkerCertificateIssuanceError("Worker ID is invalid")
    try:
        csr = x509.load_pem_x509_csr(csr_pem)
        ca_cert = x509.load_pem_x509_certificate(ca_certificate_pem)
        ca_key = serialization.load_pem_private_key(ca_private_key_pem, password=None)
    except (TypeError, ValueError) as exc:
        raise WorkerCertificateIssuanceError("CSR or CA material is invalid") from exc
    if not csr.is_signature_valid:
        raise WorkerCertificateIssuanceError("CSR signature is invalid")
    try:
        ca_constraints = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        ca_usage = ca_cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise WorkerCertificateIssuanceError("CA certificate lacks required CA constraints") from exc
    if not ca_constraints.ca or not ca_usage.key_cert_sign:
        raise WorkerCertificateIssuanceError("Configured certificate is not an authorised CA")
    ca_public_key = ca_key.public_key()
    if ca_cert.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ) != ca_public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ):
        raise WorkerCertificateIssuanceError("CA private key does not match the CA certificate")
    if isinstance(ca_public_key, rsa.RSAPublicKey):
        if ca_public_key.key_size < 3072:
            raise WorkerCertificateIssuanceError("Worker CA RSA key must be at least 3072 bits")
    elif isinstance(ca_public_key, ec.EllipticCurvePublicKey):
        if ca_public_key.curve.name not in {"secp256r1", "secp384r1"}:
            raise WorkerCertificateIssuanceError("Worker CA EC key curve is not allowed")
    else:
        raise WorkerCertificateIssuanceError("Worker CA key type is not allowed")
    if current >= ca_cert.not_valid_after_utc or current < ca_cert.not_valid_before_utc:
        raise WorkerCertificateIssuanceError("CA certificate is not currently valid")

    common_names = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if (
        len(common_names) != 1
        or common_names[0].value != worker_id
        or csr.subject != x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, worker_id)])
    ):
        raise WorkerCertificateIssuanceError("CSR common name must equal the authenticated worker ID")
    try:
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise WorkerCertificateIssuanceError("CSR must contain the OMEGA worker URI SAN") from exc
    expected_uri = f"spiffe://omega/worker/{worker_id}"
    if san.get_values_for_type(x509.UniformResourceIdentifier) != [expected_uri]:
        raise WorkerCertificateIssuanceError("CSR must contain only the exact OMEGA worker URI SAN")
    public_key = csr.public_key()
    if isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < 2048:
            raise WorkerCertificateIssuanceError("Worker RSA key must be at least 2048 bits")
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        if public_key.curve.name not in {"secp256r1", "secp384r1"}:
            raise WorkerCertificateIssuanceError("Worker EC key curve is not allowed")
    else:
        raise WorkerCertificateIssuanceError("Worker key type is not allowed")

    not_before = current
    not_after = current + MAX_CERTIFICATE_LIFETIME
    if not_after > ca_cert.not_valid_after_utc:
        raise WorkerCertificateIssuanceError("CA expires before the worker certificate")
    builder = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before.replace(tzinfo=None))
        .not_valid_after(not_after.replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(expected_uri)]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=isinstance(public_key, rsa.RSAPublicKey),
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    try:
        certificate = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
    except (TypeError, ValueError) as exc:
        raise WorkerCertificateIssuanceError("CA could not sign worker certificate") from exc
    certificate_pem = certificate.public_bytes(serialization.Encoding.PEM)
    fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
    return IssuedWorkerCertificate(certificate_pem, fingerprint, not_before, not_after)
