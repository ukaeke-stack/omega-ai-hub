import sqlite3
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from worker.github_oidc_policy import VerifiedGitHubWorkflowIdentity, GitHubOIDCTrustPolicy
from worker.identity_registry import initialize_worker_identity_schema, resolve_worker_certificate
from worker.bootstrap_issuer import bootstrap_github_actions_worker


NOW = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)


def make_ca_and_csr():
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OMEGA test CA")])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(NOW-timedelta(days=1)).not_valid_after(NOW+timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True).sign(ca_key, hashes.SHA256()))
    ca_pem = ca.public_bytes(serialization.Encoding.PEM)
    key_pem = ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption())
    worker_key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ignored")])
    ).sign(worker_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
    return ca_pem, key_pem, csr


def identity():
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


def policy():
    return GitHubOIDCTrustPolicy(
        issuer="iss", audience="aud", subject="sub", repository="owner/repo",
        repository_id="1", repository_owner_id="2", repository_visibility="public",
        ref="refs/heads/main", event_name="workflow_dispatch",
        workflow_ref="owner/repo/.github/workflows/worker.yml@refs/heads/main",
        workflow_sha="a"*40, job_workflow_ref="owner/repo/.github/workflows/worker.yml@refs/heads/main",
        job_workflow_sha="b"*40,
    )


def test_bootstrap_issues_and_registers_certificate_after_verified_grant(monkeypatch):
    from worker import bootstrap_issuer
    ca_pem, ca_key, csr = make_ca_and_csr()
    grant = SimpleNamespace(identity=identity())
    monkeypatch.setattr(bootstrap_issuer, "verify_and_consume_github_oidc_token",
                        lambda *args, **kwargs: grant)
    db = sqlite3.connect(":memory:", isolation_level=None)
    db.row_factory = sqlite3.Row
    initialize_worker_identity_schema(db)
    # The actual replay migration is required by the verifier; create its schema.
    db.execute("""CREATE TABLE github_oidc_token_replays (
        token_id TEXT PRIMARY KEY, issuer TEXT NOT NULL, audience TEXT NOT NULL,
        repository_id TEXT NOT NULL, run_id TEXT NOT NULL, run_attempt TEXT NOT NULL,
        issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER NOT NULL
    )""")
    db.execute("""CREATE TABLE github_oidc_run_attempts (
        issuer TEXT NOT NULL, audience TEXT NOT NULL, repository_id TEXT NOT NULL,
        run_id TEXT NOT NULL, run_attempt TEXT NOT NULL, consumed_at INTEGER NOT NULL,
        PRIMARY KEY(issuer,audience,repository_id,run_id,run_attempt)
    )""")
    result = bootstrap_github_actions_worker(
        token="jwt", jwks={}, policy=policy(), csr_pem=csr,
        ca_certificate_pem=ca_pem, ca_private_key_pem=ca_key,
        database=db, pool="ci-ephemeral", now=NOW,
    )
    registered = resolve_worker_certificate(db, result.certificate_fingerprint_sha256, now=NOW)
    assert result.worker_id == "gha-123456-1"
    assert registered.pool == "ci-ephemeral"
    assert registered.allowed_capability_packs == ("public-web-github-read",)
    db.close()


def test_invalid_clock_is_rejected_before_token_exchange(monkeypatch):
    from worker import bootstrap_issuer
    monkeypatch.setattr(bootstrap_issuer, "verify_and_consume_github_oidc_token",
                        lambda *args, **kwargs: pytest.fail("OIDC must not be contacted"))
    db = sqlite3.connect(":memory:")
    with pytest.raises(ValueError, match="timezone-aware"):
        bootstrap_github_actions_worker(
            token="jwt", jwks={}, policy=policy(), csr_pem=b"",
            ca_certificate_pem=b"", ca_private_key_pem=b"",
            database=db, pool="ci-ephemeral",
            now=datetime(2027, 1, 2),
        )
    db.close()
