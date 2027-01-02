"""Short-lived worker certificate issuance and peer-certificate validation.

Issuance accepts only an already cryptographically verified GitHub workflow
identity. The CA private key is supplied by a trusted issuer process and is
never persisted or returned by this module.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from worker.github_oidc_policy import VerifiedGitHubWorkflowIdentity


MAX_WORKER_CERTIFICATE_LIFETIME = timedelta(minutes=15)
_WORKER_ID = re.compile(r"gha-[0-9]{1,24}-[1-9][0-9]{0,5}")
_ALLOWED_CURVES = {"secp256r1", "secp384r1"}


class WorkerCertificateError(ValueError):
    """Worker certificate request, issuance, or validation failed."""


@dataclass(frozen=True)
class IssuedWorkerCertificate:
    worker_id: str
    pool: str
    certificate_pem: bytes
    ca_certificate_pem: bytes
    fingerprint_sha256: str
    not_before: datetime
    not_after: datetime


@dataclass(frozen=True)
class VerifiedWorkerPeer:
    worker_id: str
    pool: str
    fingerprint_sha256: str
    not_before: datetime
    not_after: datetime


def _utc(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise WorkerCertificateError("Clock must be timezone-aware")
    return value.astimezone(timezone.utc)


def _load_ca(ca_certificate_pem: bytes, ca_private_key_pem: bytes):
    try:
        ca = x509.load_pem_x509_certificate(ca_certificate_pem)
        key = serialization.load_pem_private_key(ca_private_key_pem, password=None)
        constraints = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = ca.extensions.get_extension_for_class(x509.KeyUsage).value
    except Exception as exc:
        raise WorkerCertificateError("Invalid CA certificate or private key") from exc
    if not constraints.ca or not usage.key_cert_sign:
        raise WorkerCertificateError("Configured signing certificate is not an authorized CA")
    if ca.issuer != ca.subject:
        raise WorkerCertificateError("Configured OMEGA CA must be a directly trusted root")
    try:
        ca_public = ca.public_key()
        if isinstance(ca_public, rsa.RSAPublicKey):
            ca_public.verify(ca.signature, ca.tbs_certificate_bytes, padding.PKCS1v15(), ca.signature_hash_algorithm)
        elif isinstance(ca_public, ec.EllipticCurvePublicKey):
            ca_public.verify(ca.signature, ca.tbs_certificate_bytes, ec.ECDSA(ca.signature_hash_algorithm))
        else:
            raise WorkerCertificateError("OMEGA root CA must use RSA or EC")
    except InvalidSignature as exc:
        raise WorkerCertificateError("OMEGA root CA self-signature is invalid") from exc
    if not isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
        raise WorkerCertificateError("CA signing key must be RSA or EC")
    if key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) != ca.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ):
        raise WorkerCertificateError("CA private key does not match its certificate")
    return ca, key


def _validate_csr_key(csr: x509.CertificateSigningRequest) -> None:
    if not csr.is_signature_valid:
        raise WorkerCertificateError("CSR signature is invalid")
    public = csr.public_key()
    if isinstance(public, rsa.RSAPublicKey):
        if public.key_size < 2048:
            raise WorkerCertificateError("Worker RSA key must be at least 2048 bits")
    elif isinstance(public, ec.EllipticCurvePublicKey):
        if public.curve.name not in _ALLOWED_CURVES:
            raise WorkerCertificateError("Worker EC key must use P-256 or P-384")
    else:
        raise WorkerCertificateError("Worker key type is not permitted")


def issue_worker_certificate(
    csr_pem: bytes,
    ca_certificate_pem: bytes,
    ca_private_key_pem: bytes,
    verified_identity: VerifiedGitHubWorkflowIdentity,
    *,
    pool: str,
    now: datetime | None = None,
    lifetime: timedelta = MAX_WORKER_CERTIFICATE_LIFETIME,
) -> IssuedWorkerCertificate:
    """Issue a client-auth certificate bound to verified repository run metadata."""
    current = _utc(now or datetime.now(timezone.utc))
    if not isinstance(verified_identity, VerifiedGitHubWorkflowIdentity):
        raise WorkerCertificateError("A cryptographically verified GitHub workflow identity is required")
    if (
        not isinstance(verified_identity.run_id, str)
        or not verified_identity.run_id.isdigit()
        or not isinstance(verified_identity.run_attempt, str)
        or not verified_identity.run_attempt.isdigit()
        or not 1 <= len(verified_identity.run_id) <= 24
        or not 1 <= len(verified_identity.run_attempt) <= 6
        or int(verified_identity.run_attempt) < 1
    ):
        raise WorkerCertificateError("Verified workflow run identifiers are invalid")
    if not isinstance(pool, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", pool):
        raise WorkerCertificateError("Worker pool identifier is invalid")
    if (
        not isinstance(lifetime, timedelta) or lifetime <= timedelta(0)
        or lifetime > MAX_WORKER_CERTIFICATE_LIFETIME
    ):
        raise WorkerCertificateError("Worker certificate lifetime must be at most 15 minutes")

    worker_id = f"gha-{verified_identity.run_id}-{verified_identity.run_attempt}"
    if not _WORKER_ID.fullmatch(worker_id):
        raise WorkerCertificateError("Derived worker identity is invalid")
    try:
        csr = x509.load_pem_x509_csr(csr_pem)
    except Exception as exc:
        raise WorkerCertificateError("Malformed worker CSR") from exc
    _validate_csr_key(csr)
    ca, ca_key = _load_ca(ca_certificate_pem, ca_private_key_pem)
    ca_not_before = ca.not_valid_before_utc
    ca_not_after = ca.not_valid_after_utc
    # Small backdating tolerates clock skew while total certificate validity
    # remains within the registry's strict 15-minute maximum.
    not_before = max(current - timedelta(seconds=5), ca_not_before)
    not_after = min(not_before + lifetime, ca_not_after)
    if not_after <= current or not_after <= not_before:
        raise WorkerCertificateError("CA certificate cannot cover the worker certificate validity")

    uri = f"spiffe://omega.ai/worker/{worker_id}/pool/{pool}"
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, worker_id)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
    )
    certificate = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM)
    ca_pem = ca.public_bytes(serialization.Encoding.PEM)
    return IssuedWorkerCertificate(
        worker_id=worker_id, pool=pool, certificate_pem=cert_pem,
        ca_certificate_pem=ca_pem,
        fingerprint_sha256=certificate.fingerprint(hashes.SHA256()).hex(),
        not_before=not_before, not_after=not_after,
    )


def verify_worker_peer_certificate(
    certificate_der_or_pem: bytes,
    trusted_ca_pem: bytes,
    *,
    now: datetime | None = None,
) -> VerifiedWorkerPeer:
    """Verify direct CA signature, validity, constrained SAN and client-auth usage."""
    current = _utc(now or datetime.now(timezone.utc))
    try:
        if b"-----BEGIN CERTIFICATE-----" in certificate_der_or_pem:
            leaf = x509.load_pem_x509_certificate(certificate_der_or_pem)
        else:
            leaf = x509.load_der_x509_certificate(certificate_der_or_pem)
        ca = x509.load_pem_x509_certificate(trusted_ca_pem)
        constraints = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
        ca_usage = ca.extensions.get_extension_for_class(x509.KeyUsage).value
        if not constraints.ca or not ca_usage.key_cert_sign or ca.issuer != ca.subject or leaf.issuer != ca.subject:
            raise WorkerCertificateError("Peer certificate is not issued by the configured OMEGA CA")
        if current < leaf.not_valid_before_utc or current >= leaf.not_valid_after_utc:
            raise WorkerCertificateError("Peer certificate is outside its validity window")
        if current < ca.not_valid_before_utc or current >= ca.not_valid_after_utc:
            raise WorkerCertificateError("OMEGA CA certificate is outside its validity window")
        public = ca.public_key()
        if ca.issuer != ca.subject:
            raise WorkerCertificateError("OMEGA trust anchor must be a directly trusted root")
        if isinstance(public, rsa.RSAPublicKey):
            public.verify(ca.signature, ca.tbs_certificate_bytes, padding.PKCS1v15(), ca.signature_hash_algorithm)
        elif isinstance(public, ec.EllipticCurvePublicKey):
            public.verify(ca.signature, ca.tbs_certificate_bytes, ec.ECDSA(ca.signature_hash_algorithm))
        else:
            raise WorkerCertificateError("Unsupported OMEGA root CA key type")
        if isinstance(public, rsa.RSAPublicKey):
            public.verify(leaf.signature, leaf.tbs_certificate_bytes, padding.PKCS1v15(), leaf.signature_hash_algorithm)
        elif isinstance(public, ec.EllipticCurvePublicKey):
            public.verify(leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(leaf.signature_hash_algorithm))
        elif isinstance(public, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            public.verify(leaf.signature, leaf.tbs_certificate_bytes)
        else:
            raise WorkerCertificateError("Unsupported OMEGA CA public key type")
        basic = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
        if basic.ca or not usage.digital_signature or usage.key_cert_sign or usage.crl_sign:
            raise WorkerCertificateError("Peer certificate has unsafe CA or key-usage flags")
        permitted_critical = {
            x509.BasicConstraints, x509.SubjectAlternativeName, x509.KeyUsage,
        }
        if any(
            extension.critical and not isinstance(extension.value, tuple(permitted_critical))
            for extension in leaf.extensions
        ):
            raise WorkerCertificateError("Peer certificate contains an unsupported critical extension")
        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            raise WorkerCertificateError("Peer certificate is not valid for TLS client authentication")
        if len(uris) != 1:
            raise WorkerCertificateError("Peer certificate must contain exactly one SPIFFE URI")
        match = re.fullmatch(
            r"spiffe://omega\.ai/worker/(gha-[0-9]{1,24}-[1-9][0-9]{0,5})/pool/([a-z0-9][a-z0-9._-]{0,63})",
            uris[0],
        )
        if not match:
            raise WorkerCertificateError("Peer certificate SPIFFE identity is not permitted")
        worker_id, pool = match.group(1), match.group(2)
        common_names = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if len(common_names) != 1 or common_names[0].value != worker_id:
            raise WorkerCertificateError("Peer certificate subject does not match its SPIFFE identity")
    except WorkerCertificateError:
        raise
    except InvalidSignature as exc:
        raise WorkerCertificateError("Peer certificate signature is invalid") from exc
    except Exception as exc:
        raise WorkerCertificateError("Peer certificate validation failed") from exc
    return VerifiedWorkerPeer(
        worker_id=worker_id,
        pool=pool,
        fingerprint_sha256=leaf.fingerprint(hashes.SHA256()).hex(),
        not_before=leaf.not_valid_before_utc,
        not_after=leaf.not_valid_after_utc,
    )
