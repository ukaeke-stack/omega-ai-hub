import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from worker.github_oidc_jwt import GitHubOIDCJWTError, verify_github_oidc_jwt


def _b64(value):
    raw = value if isinstance(value, bytes) else json.dumps(value, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@pytest.fixture
def signing_material():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.public_key().public_numbers()
    jwks = {"keys": [{
        "kty": "RSA",
        "use": "sig",
        "key_ops": ["verify"],
        "alg": "RS256",
        "kid": "github-test-key",
        "n": _b64(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": _b64(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
    }]}
    return private, jwks


def _token(private, header=None, claims=None, signing_input=None):
    h = _b64(header or {"alg": "RS256", "kid": "github-test-key", "typ": "JWT"})
    p = _b64(claims or {"iss": "https://token.actions.githubusercontent.com", "aud": "omega"})
    message = signing_input or f"{h}.{p}".encode("ascii")
    signature = private.sign(message, padding.PKCS1v15(), hashes.SHA256())
    return f"{h}.{p}.{_b64(signature)}"


def test_verifies_rs256_and_returns_claims_after_signature(signing_material):
    private, jwks = signing_material
    claims = {"iss": "https://token.actions.githubusercontent.com", "aud": "omega", "sub": "repo:owner/repo"}
    assert verify_github_oidc_jwt(_token(private, claims=claims), jwks) == claims


@pytest.mark.parametrize("header", [
    {"alg": "none", "kid": "github-test-key"},
    {"alg": "HS256", "kid": "github-test-key"},
    {"alg": "RS256", "kid": "missing"},
    {"alg": "RS256", "kid": "github-test-key", "jku": "https://attacker.invalid/jwks"},
    {"alg": "RS256", "kid": "github-test-key", "crit": ["exp"]},
    {"alg": "RS256", "kid": "github-test-key", "typ": "JOSE"},
])
def test_rejects_unsafe_headers(signing_material, header):
    private, jwks = signing_material
    with pytest.raises(GitHubOIDCJWTError):
        verify_github_oidc_jwt(_token(private, header=header), jwks)


def test_rejects_signature_tampering(signing_material):
    private, jwks = signing_material
    token = _token(private)
    h, p, s = token.split(".")
    changed = ("A" if s[0] != "A" else "B") + s[1:]
    with pytest.raises(GitHubOIDCJWTError, match="signature"):
        verify_github_oidc_jwt(f"{h}.{p}.{changed}", jwks)


def test_rejects_wrong_issuer_even_with_valid_signature(signing_material):
    private, jwks = signing_material
    token = _token(private, claims={"iss": "https://attacker.invalid"})
    with pytest.raises(GitHubOIDCJWTError, match="issuer"):
        verify_github_oidc_jwt(token, jwks)


def test_rejects_duplicate_json_keys(signing_material):
    private, jwks = signing_material
    payload = b'{"iss":"https://token.actions.githubusercontent.com","iss":"https://attacker.invalid"}'
    h = _b64({"alg": "RS256", "kid": "github-test-key"})
    p = _b64(payload)
    sig = private.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
    token = f"{h}.{p}.{_b64(sig)}"
    with pytest.raises(GitHubOIDCJWTError, match="duplicate"):
        verify_github_oidc_jwt(token, jwks)


def test_rejects_duplicate_kid_and_malformed_jwks(signing_material):
    private, jwks = signing_material
    duplicate = {"keys": jwks["keys"] + [dict(jwks["keys"][0])]}
    with pytest.raises(GitHubOIDCJWTError, match="duplicate"):
        verify_github_oidc_jwt(_token(private), duplicate)
    with pytest.raises(GitHubOIDCJWTError, match="exactly a keys"):
        verify_github_oidc_jwt(_token(private), {"keys": jwks["keys"], "extra": True})


def test_rejects_unsupported_key_operations(signing_material):
    private, jwks = signing_material
    bad = {"keys": [{**jwks["keys"][0], "key_ops": ["sign", "verify"]}]}
    with pytest.raises(GitHubOIDCJWTError, match="verify-only"):
        verify_github_oidc_jwt(_token(private), bad)


def test_rejects_malformed_compact_token(signing_material):
    _, jwks = signing_material
    for token in ("", "a.b", "a.b.c.d", "a..c", "a.b.c", "a+/b.c.d"):
        with pytest.raises(GitHubOIDCJWTError):
            verify_github_oidc_jwt(token, jwks)
