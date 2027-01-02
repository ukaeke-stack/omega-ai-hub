"""Fixed-origin GitHub Actions OIDC discovery and JWKS retrieval.

This module performs bounded HTTPS requests directly to the GitHub OIDC origin.
It rejects redirects, bypasses ambient proxies, validates every DNS answer and
pins the TCP connection to a validated public IP while retaining TLS SNI/hostname
verification. Cache entries are bounded and never served stale.
"""
from __future__ import annotations

import copy
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

ORIGIN = "https://token.actions.githubusercontent.com"
DISCOVERY_PATH = "/.well-known/openid-configuration"
_MAX_RESPONSE_BYTES = 64 * 1024
_MAX_TIMEOUT_SECONDS = 5.0
_MAX_CACHE_SECONDS = 3600
_MIN_CACHE_SECONDS = 30
_MAX_JWKS_KEYS = 32


class GitHubOIDCJWKSError(ValueError):
    """Discovery metadata or JWKS retrieval violated the fixed-origin policy."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise GitHubOIDCJWKSError("OIDC response contains a duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise GitHubOIDCJWKSError(f"OIDC response contains invalid numeric constant: {value}")


def _json_object(raw: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(
            raw.decode("utf-8", "strict"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except GitHubOIDCJWKSError:
        raise
    except (UnicodeError, json.JSONDecodeError):
        raise GitHubOIDCJWKSError(f"{label} is not valid UTF-8 JSON") from None
    if not isinstance(value, dict):
        raise GitHubOIDCJWKSError(f"{label} must be a JSON object")
    return value


def _resolve_public_ip(host: str) -> str:
    try:
        answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise GitHubOIDCJWKSError(
            f"GitHub OIDC DNS resolution failed: {type(exc).__name__}"
        ) from None
    addresses: list[str] = []
    for answer in answers:
        raw = str(answer[4][0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            raise GitHubOIDCJWKSError("DNS returned an invalid IP address") from None
        if not ip.is_global or ip.is_reserved:
            raise GitHubOIDCJWKSError("DNS returned a non-global or reserved IP address")
        if raw not in addresses:
            addresses.append(raw)
    if not addresses:
        raise GitHubOIDCJWKSError("DNS returned no addresses")
    return addresses[0]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, ip: str, *, timeout: float):
        self._ip = ip
        super().__init__(host, port=443, timeout=timeout, context=ssl.create_default_context())

    def connect(self) -> None:
        raw = socket.create_connection((self._ip, 443), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def _https_get(path: str, *, timeout: float) -> tuple[bytes, Mapping[str, str]]:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or path.startswith("//")
        or "://" in path
        or any(ord(ch) < 0x20 or ch.isspace() for ch in path)
        or len(path) > 2048
    ):
        raise GitHubOIDCJWKSError("OIDC request path is invalid")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise GitHubOIDCJWKSError("OIDC timeout must be numeric")
    if not 0.5 <= float(timeout) <= _MAX_TIMEOUT_SECONDS:
        raise GitHubOIDCJWKSError("OIDC timeout is outside the permitted range")

    ip = _resolve_public_ip("token.actions.githubusercontent.com")
    connection = _PinnedHTTPSConnection(
        "token.actions.githubusercontent.com", ip, timeout=float(timeout)
    )
    try:
        connection.request(
            "GET",
            path,
            headers={
                "Host": "token.actions.githubusercontent.com",
                "Accept": "application/json",
                "Accept-Encoding": "identity",
                "Connection": "close",
                "User-Agent": "OMEGA-OIDC-verifier/1",
            },
        )
        response = connection.getresponse()
        if response.status != 200:
            # Redirects are deliberately not followed.
            raise GitHubOIDCJWKSError(f"GitHub OIDC endpoint returned HTTP {response.status}")
        if response.getheader("Content-Encoding", "identity").lower() not in ("", "identity"):
            raise GitHubOIDCJWKSError("Compressed OIDC responses are not accepted")
        declared = response.getheader("Content-Length")
        if declared is not None:
            if not declared.isdigit() or int(declared) > _MAX_RESPONSE_BYTES:
                raise GitHubOIDCJWKSError("OIDC response Content-Length is invalid or oversized")
        body = response.read(_MAX_RESPONSE_BYTES + 1)
        if len(body) > _MAX_RESPONSE_BYTES:
            raise GitHubOIDCJWKSError("OIDC response exceeds its size limit")
        if declared is not None and len(body) != int(declared):
            raise GitHubOIDCJWKSError("OIDC response length does not match Content-Length")
        return body, {key.lower(): value for key, value in response.getheaders()}
    except GitHubOIDCJWKSError:
        raise
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise GitHubOIDCJWKSError(f"GitHub OIDC HTTPS request failed: {type(exc).__name__}") from None
    finally:
        connection.close()


def _cache_lifetime(headers: Mapping[str, str]) -> int:
    """Return a safe cache lifetime; absent/no-store directives mean no caching."""
    cache_control = headers.get("cache-control", "")
    values = []
    no_store = False
    for directive in cache_control.split(","):
        name, sep, value = directive.strip().partition("=")
        name = name.strip().lower()
        if name in {"no-store", "no-cache"}:
            no_store = True
        if name == "max-age":
            candidate = value.strip().strip('"') if sep else ""
            if not candidate.isdigit():
                raise GitHubOIDCJWKSError("OIDC response max-age is malformed")
            values.append(int(candidate))
    if len(values) > 1:
        raise GitHubOIDCJWKSError("OIDC response contains ambiguous max-age directives")
    if no_store or not values:
        return 0
    return min(values[0], _MAX_CACHE_SECONDS)


def _validate_discovery(metadata: Mapping[str, Any]) -> str:
    if metadata.get("issuer") != ORIGIN:
        raise GitHubOIDCJWKSError("OIDC discovery issuer does not match the pinned origin")
    jwks_uri = metadata.get("jwks_uri")
    if not isinstance(jwks_uri, str):
        raise GitHubOIDCJWKSError("OIDC discovery metadata has no JWKS URI")
    try:
        parsed = urlsplit(jwks_uri)
        parsed_port = parsed.port
    except ValueError:
        raise GitHubOIDCJWKSError("OIDC discovery JWKS URI is malformed") from None
    if (
        parsed.scheme != "https"
        or parsed.hostname != "token.actions.githubusercontent.com"
        or parsed_port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or not parsed.path.startswith("/")
        or parsed.path.startswith("//")
        or len(jwks_uri) > 2048
    ):
        raise GitHubOIDCJWKSError("OIDC discovery JWKS URI is outside the pinned origin")
    return parsed.path


def _validate_jwks(jwks: Mapping[str, Any]) -> None:
    if set(jwks) != {"keys"} or not isinstance(jwks.get("keys"), list):
        raise GitHubOIDCJWKSError("JWKS must contain exactly a keys array")
    keys = jwks["keys"]
    if not 1 <= len(keys) <= _MAX_JWKS_KEYS:
        raise GitHubOIDCJWKSError("JWKS key count is outside the permitted range")
    seen: set[str] = set()
    for key in keys:
        if not isinstance(key, Mapping):
            raise GitHubOIDCJWKSError("JWKS contains a non-object key")
        kid = key.get("kid")
        if not isinstance(kid, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", kid):
            raise GitHubOIDCJWKSError("JWKS contains an invalid key ID")
        if kid in seen:
            raise GitHubOIDCJWKSError("JWKS contains duplicate key IDs")
        seen.add(kid)
        if key.get("kty") != "RSA" or key.get("use") != "sig":
            raise GitHubOIDCJWKSError("JWKS contains an unsupported key type or use")
        if "d" in key:
            raise GitHubOIDCJWKSError("JWKS unexpectedly contains private key material")


@dataclass(frozen=True)
class OIDCKeySet:
    issuer: str
    jwks: Mapping[str, Any]
    fetched_at: float
    expires_at: float


class GitHubOIDCJWKSCache:
    """Small in-memory cache; expired data is never returned as a fallback."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._entry: OIDCKeySet | None = None

    def clear(self) -> None:
        self._entry = None

    def get(self, *, force_refresh: bool = False, timeout: float = 3.0) -> OIDCKeySet:
        now = self._clock()
        if not force_refresh and self._entry is not None and now < self._entry.expires_at:
            return OIDCKeySet(
                issuer=self._entry.issuer,
                jwks=copy.deepcopy(self._entry.jwks),
                fetched_at=self._entry.fetched_at,
                expires_at=self._entry.expires_at,
            )

        discovery_body, discovery_headers = _https_get(DISCOVERY_PATH, timeout=timeout)
        discovery = _json_object(discovery_body, "OIDC discovery metadata")
        jwks_path = _validate_discovery(discovery)
        jwks_body, jwks_headers = _https_get(jwks_path, timeout=timeout)
        jwks = _json_object(jwks_body, "JWKS")
        _validate_jwks(jwks)

        # Both documents must be cacheable; use the shorter advertised lifetime.
        lifetime = min(_cache_lifetime(discovery_headers), _cache_lifetime(jwks_headers))
        fetched_at = self._clock()
        entry = OIDCKeySet(
            issuer=ORIGIN,
            jwks=jwks,
            fetched_at=fetched_at,
            expires_at=fetched_at + lifetime,
        )
        self._entry = entry
        return OIDCKeySet(
            issuer=entry.issuer,
            jwks=copy.deepcopy(entry.jwks),
            fetched_at=entry.fetched_at,
            expires_at=entry.expires_at,
        )


def verify_with_cached_github_oidc_jwks(
    token: str,
    policy: Any,
    *,
    now: int,
    cache: GitHubOIDCJWKSCache,
    timeout: float = 3.0,
):
    """Verify a token, refreshing JWKS once when its signing kid is not cached.

    Only the specific unknown-key condition triggers a forced metadata refresh.
    Signature failures, policy failures, and malformed tokens are never retried.
    """
    from worker.github_oidc_jwt import (
        UnknownGitHubOIDCSigningKeyError,
        verify_and_validate_github_oidc_token,
    )

    keyset = cache.get(timeout=timeout)
    try:
        return verify_and_validate_github_oidc_token(
            token, keyset.jwks, policy, now=now
        )
    except UnknownGitHubOIDCSigningKeyError:
        pass
    refreshed = cache.get(force_refresh=True, timeout=timeout)
    return verify_and_validate_github_oidc_token(
        token, refreshed.jwks, policy, now=now
    )
