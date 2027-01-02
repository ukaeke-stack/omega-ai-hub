from datetime import datetime, timedelta, timezone
import sqlite3

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from worker.certificate_authority import issue_worker_certificate
from worker.github_oidc_policy import VerifiedGitHubWorkflowIdentity
from worker.identity_registry import (
    initialize_worker_identity_schema, register_worker, register_worker_certificate,
    set_worker_status,
)
from worker.mtls_authentication import (
    WorkerPeerAuthenticationError, authenticate_worker_peer,
)

NOW = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)


def fixture_identity():
    return VerifiedGitHubWorkflowIdentity(
        issuer="https://token.actions.githubusercontent.com", audience="omega",
        subject="repo:owner/repo", repository="owner/repo", repository_id="1",
        repository_owner_id="2", ref="refs/heads/main", event_name="workflow_dispatch",
        workflow_ref="owner/repo/.github/workflows/worker.yml@refs/heads/main",
        workflow_sha="a"*40, job_workflow_ref="owner/repo/.github/workflows/worker.yml@refs/heads/main",
        job_workflow_sha="b"*40, run_id="123456", run_attempt="1", run_number="2",
        commit_sha="c"*40, actor_id="3", token_id="jti",
        issued_at=int(NOW.timestamp())-10, expires_at=int(NOW.timestamp())+200,
    )


def make_issued():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OMEGA CA")])
    ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(NOW-timedelta(days=1)).not_valid_after(NOW+timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True).sign(key, hashes.SHA256()))
    ca_pem = ca.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    worker_key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "untrusted-name")])
    ).sign(worker_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
    cert = issue_worker_certificate(csr, ca_pem, key_pem, fixture_identity(),
                                     pool="ci-ephemeral", now=NOW)
    return ca_pem, cert


def test_authenticates_registry_bound_mtls_peer_and_authorizes_pack():
    ca_pem, cert = make_issued()
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    initialize_worker_identity_schema(db)
    register_worker(db, cert.worker_id, "ci-ephemeral", ["public-web-github-read"], "issuer", now=NOW)
    register_worker_certificate(db, cert.worker_id, cert.fingerprint_sha256,
                                cert.not_before, cert.not_after, now=NOW)
    worker = authenticate_worker_peer(
        db, cert.certificate_pem, ca_pem,
        required_pool="ci-ephemeral", required_capability_pack="public-web-github-read", now=NOW,
    )
    assert worker.worker_id == cert.worker_id
    db.close()


def test_rejects_wrong_pool_pack_and_revoked_worker():
    ca_pem, cert = make_issued()
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    initialize_worker_identity_schema(db)
    register_worker(db, cert.worker_id, "ci-ephemeral", ["public-web-github-read"], "issuer", now=NOW)
    register_worker_certificate(db, cert.worker_id, cert.fingerprint_sha256,
                                cert.not_before, cert.not_after, now=NOW)
    with pytest.raises(WorkerPeerAuthenticationError, match="pool"):
        authenticate_worker_peer(db, cert.certificate_pem, ca_pem, required_pool="other", now=NOW)
    with pytest.raises(WorkerPeerAuthenticationError, match="capability pack"):
        authenticate_worker_peer(db, cert.certificate_pem, ca_pem,
                                 required_capability_pack="browser-social", now=NOW)
    set_worker_status(db, cert.worker_id, "revoked", now=NOW)
    with pytest.raises(WorkerPeerAuthenticationError):
        authenticate_worker_peer(db, cert.certificate_pem, ca_pem, now=NOW)
    db.close()


def test_rejects_non_certificate_peer_material():
    db = sqlite3.connect(":memory:")
    with pytest.raises(WorkerPeerAuthenticationError):
        authenticate_worker_peer(db, b"fingerprint-from-header", b"not-a-ca", now=NOW)
    db.close()
