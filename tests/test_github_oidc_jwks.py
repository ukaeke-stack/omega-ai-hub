from __future__ import annotations

import pytest

from worker import github_oidc_jwks as oidc


def test_discovery_requires_exact_issuer_and_same_origin_jwks_uri():
    assert oidc._validate_discovery({
        "issuer": oidc.ORIGIN,
        "jwks_uri": oidc.ORIGIN + "/.well-known/jwks",
    }) == "/.well-known/jwks"


@pytest.mark.parametrize("uri", [
    "https://attacker.example/jwks",
    "http://token.actions.githubusercontent.com/jwks",
    "https://token.actions.githubusercontent.com.evil.example/jwks",
    "https://user@token.actions.githubusercontent.com/jwks",
    "https://token.actions.githubusercontent.com:444/jwks",
    "https://token.actions.githubusercontent.com/jwks?redirect=https://evil.example",
    "https://token.actions.githubusercontent.com/jwks#fragment",
    "//attacker.example/jwks",
])
def test_discovery_rejects_jwks_uri_outside_fixed_origin(uri):
    with pytest.raises(oidc.GitHubOIDCJWKSError):
        oidc._validate_discovery({"issuer": oidc.ORIGIN, "jwks_uri": uri})


def test_discovery_rejects_wrong_issuer():
    with pytest.raises(oidc.GitHubOIDCJWKSError, match="issuer"):
        oidc._validate_discovery({
            "issuer": "https://attacker.example",
            "jwks_uri": oidc.ORIGIN + "/keys",
        })


def test_json_parser_rejects_duplicate_keys_and_nonfinite_numbers():
    with pytest.raises(oidc.GitHubOIDCJWKSError, match="duplicate"):
        oidc._json_object(b'{"issuer":"a","issuer":"b"}', "metadata")
    with pytest.raises(oidc.GitHubOIDCJWKSError, match="numeric constant"):
        oidc._json_object(b'{"max_age":NaN}', "metadata")


def test_jwks_validation_rejects_duplicate_ids_private_keys_and_wrong_types():
    valid = {"keys": [{"kid": "key-1", "kty": "RSA", "use": "sig", "n": "AQ", "e": "Aw"}]}
    oidc._validate_jwks(valid)
    with pytest.raises(oidc.GitHubOIDCJWKSError, match="duplicate"):
        oidc._validate_jwks({"keys": valid["keys"] * 2})
    with pytest.raises(oidc.GitHubOIDCJWKSError, match="private"):
        oidc._validate_jwks({"keys": [{**valid["keys"][0], "d": "secret"}]})
    with pytest.raises(oidc.GitHubOIDCJWKSError, match="unsupported"):
        oidc._validate_jwks({"keys": [{**valid["keys"][0], "use": "enc"}]})


@pytest.mark.parametrize("headers,expected", [
    ({"cache-control": "public, max-age=600"}, 600),
    ({"cache-control": "max-age=999999"}, oidc._MAX_CACHE_SECONDS),
    ({"cache-control": "max-age=0"}, 0),
])
def test_cache_lifetime_is_bounded(headers, expected):
    assert oidc._cache_lifetime(headers) == expected


@pytest.mark.parametrize("headers", [
    {},
    {"cache-control": "no-store"},
    {"cache-control": "max-age=10, max-age=20"},
    {"cache-control": "max-age=not-a-number"},
])
def test_cache_lifetime_rejects_missing_or_ambiguous_max_age(headers):
    with pytest.raises(oidc.GitHubOIDCJWKSError):
        oidc._cache_lifetime(headers)


def test_cache_refresh_uses_shortest_lifetime_and_never_serves_expired(monkeypatch):
    now = [100.0]
    calls = []
    discovery = b'{"issuer":"https://token.actions.githubusercontent.com","jwks_uri":"https://token.actions.githubusercontent.com/keys"}'
    jwks = b'{"keys":[{"kid":"key-1","kty":"RSA","use":"sig","n":"AQ","e":"Aw"}]}'

    def fake_get(path, *, timeout):
        calls.append(path)
        if path == oidc.DISCOVERY_PATH:
            return discovery, {"cache-control": "max-age=120"}
        return jwks, {"cache-control": "max-age=60"}

    monkeypatch.setattr(oidc, "_https_get", fake_get)
    cache = oidc.GitHubOIDCJWKSCache(clock=lambda: now[0])
    first = cache.get()
    assert first.expires_at == 160.0
    assert cache.get() is first
    assert len(calls) == 2

    now[0] = 161.0
    second = cache.get()
    assert second is not first
    assert len(calls) == 4


def test_force_refresh_bypasses_fresh_cache(monkeypatch):
    calls = []
    discovery = b'{"issuer":"https://token.actions.githubusercontent.com","jwks_uri":"https://token.actions.githubusercontent.com/keys"}'
    jwks = b'{"keys":[{"kid":"key-1","kty":"RSA","use":"sig","n":"AQ","e":"Aw"}]}'

    def fake_get(path, *, timeout):
        calls.append(path)
        return (discovery if path == oidc.DISCOVERY_PATH else jwks), {"cache-control": "max-age=300"}

    monkeypatch.setattr(oidc, "_https_get", fake_get)
    cache = oidc.GitHubOIDCJWKSCache(clock=lambda: 10.0)
    first = cache.get()
    second = cache.get(force_refresh=True)
    assert second is not first
    assert len(calls) == 4


def test_https_transport_rejects_invalid_paths_before_network(monkeypatch):
    def forbidden(_host):
        raise AssertionError("DNS must not run for an invalid path")

    monkeypatch.setattr(oidc, "_resolve_public_ip", forbidden)
    for path in ("https://attacker.example/", "//attacker.example/", "/a b", "/a\n"):
        with pytest.raises(oidc.GitHubOIDCJWKSError):
            oidc._https_get(path, timeout=2)


def test_unknown_kid_triggers_one_forced_jwks_refresh(monkeypatch):
    from types import SimpleNamespace
    from worker import github_oidc_jwt

    class FakeCache:
        def __init__(self):
            self.calls = []

        def get(self, *, force_refresh=False, timeout=3.0):
            self.calls.append(force_refresh)
            kid = "old-key" if not force_refresh else "new-key"
            return SimpleNamespace(jwks={"keys": [{"kid": kid}]})

    def fake_verify(token, jwks, policy, *, now):
        if jwks["keys"][0]["kid"] != token:
            raise github_oidc_jwt.GitHubOIDCJWTError(
                "JWT signing key ID is unknown or ambiguous"
            )
        return "verified-identity"

    monkeypatch.setattr(github_oidc_jwt, "verify_and_validate_github_oidc_token", fake_verify)
    cache = FakeCache()
    assert oidc.verify_with_cached_github_oidc_jwks(
        "new-key", object(), now=123, cache=cache
    ) == "verified-identity"
    assert cache.calls == [False, True]


def test_non_key_verification_failure_does_not_trigger_refresh(monkeypatch):
    from types import SimpleNamespace
    from worker import github_oidc_jwt

    class FakeCache:
        calls = 0

        def get(self, *, force_refresh=False, timeout=3.0):
            self.calls += 1
            return SimpleNamespace(jwks={"keys": [{"kid": "key"}]})

    def fail_signature(*args, **kwargs):
        raise github_oidc_jwt.GitHubOIDCJWTError("JWT signature verification failed")

    monkeypatch.setattr(github_oidc_jwt, "verify_and_validate_github_oidc_token", fail_signature)
    cache = FakeCache()
    with pytest.raises(github_oidc_jwt.GitHubOIDCJWTError, match="signature"):
        oidc.verify_with_cached_github_oidc_jwks(
            "token", object(), now=123, cache=cache
        )
    assert cache.calls == 1
