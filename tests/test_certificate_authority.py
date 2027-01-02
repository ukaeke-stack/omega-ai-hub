from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from worker.certificate_authority import (
    WorkerCertificateError, issue_worker_certificate, verify_worker_peer_certificate,
)
from worker.github_oidc_policy import VerifiedGitHubWorkflowIdentity

NOW = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)


def make_ca():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OMEGA Test CA")])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(NOW-timedelta(days=1)).not_valid_after(NOW+timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True).sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


def make_identity(**changes):
    from dataclasses import replace
    base = VerifiedGitHubWorkflowIdentity(
        issuer="https://token.actions.githubusercontent.com", audience="omega",
        subject="repo:owner/repo", repository="owner/repo", repository_id="1",
        repository_owner_id="2", ref="refs/heads/main", event_name="workflow_dispatch",
        workflow_ref="owner/repo/.github/workflows/worker.yml@refs/heads/main",
        workflow_sha="a"*40, job_workflow_ref="owner/repo/.github/workflows/worker.yml@refs/heads/main",
        job_workflow_sha="b"*40, run_id="123456", run_attempt="1",
        run_number="2", commit_sha="c"*40, actor_id="3", token_id="jti",
        issued_at=NOW.timestamp().__int__()-10, expires_at=NOW.timestamp().__int__()+200,
    )
    return replace(base, **changes)


def make_csr():
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ignored-by-issuer")])
    ).sign(key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM)


def test_issue_and_validate_short_lived_worker_certificate():
    ca_pem, ca_key = make_ca()
    issued = issue_worker_certificate(make_csr(), ca_pem, ca_key, make_identity(),
                                      pool="ci-ephemeral", now=NOW)
    assert issued.worker_id == "gha-123456-1"
    assert issued.not_after - issued.not_before <= timedelta(minutes=15)
    peer = verify_worker_peer_certificate(issued.certificate_pem, ca_pem, now=NOW)
    assert peer.worker_id == issued.worker_id
    assert peer.fingerprint_sha256 == issued.fingerprint_sha256


def test_certificate_expiry_is_rejected():
    ca_pem, ca_key = make_ca()
    issued = issue_worker_certificate(make_csr(), ca_pem, ca_key, make_identity(),
                                      pool="ci-ephemeral", now=NOW)
    with pytest.raises(WorkerCertificateError, match="validity window"):
        verify_worker_peer_certificate(issued.certificate_pem, ca_pem,
                                       now=issued.not_after)


def test_untrusted_ca_cannot_validate_peer_certificate():
    ca_pem, ca_key = make_ca()
    other_ca, _ = make_ca()
    issued = issue_worker_certificate(make_csr(), ca_pem, ca_key, make_identity(),
                                      pool="ci-ephemeral", now=NOW)
    with pytest.raises(WorkerCertificateError):
        verify_worker_peer_certificate(issued.certificate_pem, other_ca, now=NOW)


def test_invalid_csr_signature_is_rejected():
    ca_pem, ca_key = make_ca()
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")])
    ).sign(key, hashes.SHA256())
    # Corrupt the DER signature bytes while retaining a PEM envelope.
    der = bytearray(csr.public_bytes(serialization.Encoding.DER))
    der[-1] ^= 1
    import base64
    corrupted = b"-----BEGIN CERTIFICATE REQUEST-----\n" + base64.encodebytes(bytes(der)) + b"-----END CERTIFICATE REQUEST-----\n"
    with pytest.raises(WorkerCertificateError, match="CSR signature"):
        issue_worker_certificate(corrupted, ca_pem, ca_key, make_identity(),
                                 pool="ci-ephemeral", now=NOW)


def test_rejects_overlong_certificate_lifetime():
    ca_pem, ca_key = make_ca()
    with pytest.raises(WorkerCertificateError, match="at most 15 minutes"):
        issue_worker_certificate(make_csr(), ca_pem, ca_key, make_identity(),
            pool="ci-ephemeral", now=NOW, lifetime=timedelta(minutes=16))
