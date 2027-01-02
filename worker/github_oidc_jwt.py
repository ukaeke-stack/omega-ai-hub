"""Cryptographic verifier for GitHub Actions OIDC compact JWTs.

JWKS retrieval, cache refresh, and transport security are deliberately separate.
Callers must supply a freshly retrieved JWKS from the pinned GitHub OIDC origin.
Claims are returned only after RS256 signature verification.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from worker.github_oidc_policy import (
    GitHubOIDCTrustPolicy,
    VerifiedGitHubWorkflowIdentity,
    validate_verified_github_oidc_claims,
)


class GitHubOIDCJWTError(ValueError):
    """A GitHub OIDC token or signing key is invalid."""


class UnknownGitHubOIDCSigningKeyError(GitHubOIDCJWTError):
    """The token key ID is not present uniquely in the current JWKS."""


_MAX_TOKEN_BYTES = 16 * 1024
_MAX_HEADER_BYTES = 2 * 1024
_MAX_CLAIMS_BYTES = 12 * 1024
_MAX_JWKS_KEYS = 32
_KID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")


def _decode_segment(segment: str, *, maximum: int, label: str) -> bytes:
    if not isinstance(segment, str) or not segment or len(segment) > maximum * 2:
        raise GitHubOIDCJWTError(f"JWT {label} segment is empty or oversized")
    if not _B64URL.fullmatch(segment):
        raise GitHubOIDCJWTError(f"JWT {label} segment is not canonical base64url")
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (ValueError, binascii.Error):
        raise GitHubOIDCJWTError(f"JWT {label} segment is malformed") from None
    if len(raw) > maximum:
        raise GitHubOIDCJWTError(f"JWT {label} segment exceeds its size limit")
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != segment:
        raise GitHubOIDCJWTError(f"JWT {label} segment is not canonical base64url")
    return raw


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise GitHubOIDCJWTError("JWT JSON contains a duplicate object key")
        result[key] = value
    return result


def _reject_non_json_constant(value: str) -> None:
    raise GitHubOIDCJWTError(f"JWT JSON contains unsupported numeric constant: {value}")


def _json_object(raw: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(
            raw.decode("utf-8", "strict"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_non_json_constant,
        )
    except GitHubOIDCJWTError:
        raise
    except (UnicodeError, json.JSONDecodeError):
        raise GitHubOIDCJWTError(f"JWT {label} is not valid UTF-8 JSON") from None
    if not isinstance(value, dict):
        raise GitHubOIDCJWTError(f"JWT {label} must be a JSON object")
    return value


def _uint_from_jwk(value: Any, label: str) -> int:
    if not isinstance(value, str) or not value or not _B64URL.fullmatch(value):
        raise GitHubOIDCJWTError(f"JWKS RSA {label} is malformed")
    raw = _decode_segment(value, maximum=1024, label=f"RSA {label}")
    if not raw or raw[0] == 0:
        raise GitHubOIDCJWTError(f"JWKS RSA {label} is not minimally encoded")
    return int.from_bytes(raw, "big")


def _resolve_rs256_key(jwks: Mapping[str, Any], kid: str) -> rsa.RSAPublicKey:
    if not isinstance(jwks, Mapping) or set(jwks) != {"keys"}:
        raise GitHubOIDCJWTError("JWKS must contain exactly a keys array")
    keys = jwks.get("keys")
    if not isinstance(keys, list) or not 1 <= len(keys) <= _MAX_JWKS_KEYS:
        raise GitHubOIDCJWTError("JWKS key set is empty or exceeds its limit")
    matching = []
    seen: set[str] = set()
    for item in keys:
        if not isinstance(item, Mapping):
            raise GitHubOIDCJWTError("JWKS contains a non-object key")
        key_id = item.get("kid")
        if not isinstance(key_id, str) or not _KID.fullmatch(key_id):
            raise GitHubOIDCJWTError("JWKS contains an invalid key ID")
        if key_id in seen:
            raise GitHubOIDCJWTError("JWKS contains duplicate key IDs")
        seen.add(key_id)
        if key_id == kid:
            matching.append(item)
    if len(matching) != 1:
        raise UnknownGitHubOIDCSigningKeyError("JWT signing key ID is unknown or ambiguous")
    jwk = matching[0]
    if any(name in jwk for name in ("d", "p", "q", "dp", "dq", "qi", "oth")):
        raise GitHubOIDCJWTError("JWKS unexpectedly contains private RSA key material")
    if jwk.get("kty") != "RSA" or jwk.get("use") != "sig":
        raise GitHubOIDCJWTError("JWT signing key is not an RSA signature key")
    if "alg" in jwk and jwk["alg"] != "RS256":
        raise GitHubOIDCJWTError("JWKS signing key algorithm is not RS256")
    if "key_ops" in jwk and jwk["key_ops"] != ["verify"]:
        raise GitHubOIDCJWTError("JWKS signing key operations are not verify-only")
    modulus = _uint_from_jwk(jwk.get("n"), "modulus")
    exponent = _uint_from_jwk(jwk.get("e"), "exponent")
    if not 2048 <= modulus.bit_length() <= 4096:
        raise GitHubOIDCJWTError("JWKS RSA modulus size is outside 2048-4096 bits")
    if exponent < 3 or exponent > 0xFFFFFFFF or exponent % 2 == 0:
        raise GitHubOIDCJWTError("JWKS RSA public exponent is invalid")
    try:
        return rsa.RSAPublicNumbers(exponent, modulus).public_key()
    except ValueError:
        raise GitHubOIDCJWTError("JWKS RSA public key is invalid") from None


def verify_github_oidc_jwt(
    token: str,
    jwks: Mapping[str, Any],
) -> dict[str, Any]:
    """Verify compact JWT signature and issuer; return claims only after success.

    The caller is responsible for obtaining JWKS over a fixed-origin, TLS-
    verified, redirect-disabled transport and enforcing its cache freshness.
    The post-signature identity/time policy is applied separately.
    """
    if not isinstance(token, str) or not token:
        raise GitHubOIDCJWTError("JWT is empty or exceeds its total size limit")
    try:
        token_size = len(token.encode("ascii", "strict"))
    except UnicodeEncodeError:
        raise GitHubOIDCJWTError("JWT compact serialization must be ASCII") from None
    if token_size > _MAX_TOKEN_BYTES:
        raise GitHubOIDCJWTError("JWT is empty or exceeds its total size limit")
    parts = token.split(".")
    if len(parts) != 3:
        raise GitHubOIDCJWTError("JWT must use compact three-segment serialization")
    header_raw = _decode_segment(parts[0], maximum=_MAX_HEADER_BYTES, label="header")
    claims_raw = _decode_segment(parts[1], maximum=_MAX_CLAIMS_BYTES, label="claims")
    signature = _decode_segment(parts[2], maximum=512, label="signature")
    header = _json_object(header_raw, "header")
    if header.get("alg") != "RS256":
        raise GitHubOIDCJWTError("JWT algorithm must be exactly RS256")
    if "crit" in header or "b64" in header or "jku" in header or "x5u" in header:
        raise GitHubOIDCJWTError("JWT uses an unsupported critical or remote-key header")
    if "typ" in header and header["typ"] != "JWT":
        raise GitHubOIDCJWTError("JWT type header is unsupported")
    kid = header.get("kid")
    if not isinstance(kid, str) or not _KID.fullmatch(kid):
        raise GitHubOIDCJWTError("JWT key ID is missing or malformed")

    key = _resolve_rs256_key(jwks, kid)
    expected_signature_size = (key.key_size + 7) // 8
    if len(signature) != expected_signature_size:
        raise GitHubOIDCJWTError("JWT signature length does not match the RSA key")
    try:
        key.verify(signature, f"{parts[0]}.{parts[1]}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise GitHubOIDCJWTError("JWT signature verification failed") from None

    claims = _json_object(claims_raw, "claims")
    if claims.get("iss") != "https://token.actions.githubusercontent.com":
        raise GitHubOIDCJWTError("JWT issuer does not match the pinned GitHub Actions issuer")
    return claims


def verify_and_validate_github_oidc_token(
    token: str,
    jwks: Mapping[str, Any],
    policy: GitHubOIDCTrustPolicy,
    *,
    now: int,
) -> VerifiedGitHubWorkflowIdentity:
    """Perform signature verification before applying the exact OMEGA trust policy."""
    claims = verify_github_oidc_jwt(token, jwks)
    return validate_verified_github_oidc_claims(claims, policy, now=now)
