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
    {"cache-control": "no-cache"},
    {"cache-control": "max-age=600, no-store"},
])
def test_cache_lifetime_disables_cache_when_not_explicitly_cacheable(headers):
    assert oidc._cache_lifetime(headers) == 0


@pytest.mark.parametrize("headers", [
    {"cache-control": "max-age=10, max-age=20"},
    {"cache-control": "max-age=not-a-number"},
])
def test_cache_lifetime_rejects_ambiguous_or_malformed_max_age(headers):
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
    cached_copy = cache.get()
    assert cached_copy == first
    assert cached_copy is not first
    cached_copy.jwks["keys"][0]["kid"] = "attacker-mutated"
    assert cache.get().jwks["keys"][0]["kid"] == "key-1"
    assert len(calls) == 2

    now[0] = 161.0
    second = cache.get()
    assert second != first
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
            raise github_oidc_jwt.UnknownGitHubOIDCSigningKeyError(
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



@pytest.mark.parametrize("answers", [
    [("8.8.8.8",), ("127.0.0.1",)],
    [("8.8.8.8",), ("169.254.169.254",)],
    [("not-an-ip",)],
    [],
])
def test_dns_rejects_mixed_private_invalid_or_empty_answers(monkeypatch, answers):
    import socket

    rows = []
    for item in answers:
        rows.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (item[0], 443)))
    monkeypatch.setattr(oidc.socket, "getaddrinfo", lambda *a, **k: rows)
    with pytest.raises(oidc.GitHubOIDCJWKSError):
        oidc._resolve_public_ip("token.actions.githubusercontent.com")


def test_dns_returns_only_validated_public_address(monkeypatch):
    import socket

    monkeypatch.setattr(
        oidc.socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),
        ],
    )
    assert oidc._resolve_public_ip("token.actions.githubusercontent.com") == "8.8.8.8"


@pytest.mark.parametrize("uri", [
    "https://token.actions.githubusercontent.com:invalid/keys",
    "https://token.actions.githubusercontent.com:99999/keys",
])
def test_discovery_rejects_malformed_ports_as_policy_errors(uri):
    with pytest.raises(oidc.GitHubOIDCJWKSError, match="malformed"):
        oidc._validate_discovery({"issuer": oidc.ORIGIN, "jwks_uri": uri})


class _FakeResponse:
    def __init__(self, status=200, body=b"{}", headers=None):
        self.status = status
        self._body = body
        self._headers = headers or {"Content-Length": str(len(body))}

    def getheader(self, name, default=None):
        return next((v for k, v in self._headers.items() if k.lower() == name.lower()), default)

    def getheaders(self):
        return list(self._headers.items())

    def read(self, size):
        return self._body[:size]


class _FakeConnection:
    def __init__(self, response):
        self.response = response
        self.request_args = None
        self.closed = False

    def request(self, *args, **kwargs):
        self.request_args = (args, kwargs)

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


@pytest.mark.parametrize("response,match", [
    (_FakeResponse(status=302, headers={"Location": "https://attacker.example/"}), "HTTP 302"),
    (_FakeResponse(body=b"{}" * (oidc._MAX_RESPONSE_BYTES // 2 + 2),
                   headers={"Content-Length": str(oidc._MAX_RESPONSE_BYTES + 1)}), "Content-Length"),
    (_FakeResponse(body=b"{}", headers={"Content-Encoding": "gzip", "Content-Length": "2"}), "Compressed"),
    (_FakeResponse(body=b"{", headers={"Content-Length": "2"}), "does not match"),
])
def test_https_get_rejects_redirect_compression_and_invalid_lengths(monkeypatch, response, match):
    connection = _FakeConnection(response)
    monkeypatch.setattr(oidc, "_resolve_public_ip", lambda host: "8.8.8.8")
    monkeypatch.setattr(oidc, "_PinnedHTTPSConnection", lambda *a, **k: connection)
    with pytest.raises(oidc.GitHubOIDCJWKSError, match=match):
        oidc._https_get("/.well-known/jwks", timeout=2)
    assert connection.closed


def test_https_get_sends_fixed_host_and_identity_encoding(monkeypatch):
    response = _FakeResponse(body=b'{"ok":true}')
    connection = _FakeConnection(response)
    monkeypatch.setattr(oidc, "_resolve_public_ip", lambda host: "8.8.8.8")
    monkeypatch.setattr(oidc, "_PinnedHTTPSConnection", lambda *a, **k: connection)
    body, headers = oidc._https_get("/keys", timeout=2)
    args, kwargs = connection.request_args
    assert args == ("GET", "/keys")
    assert kwargs["headers"]["Host"] == "token.actions.githubusercontent.com"
    assert kwargs["headers"]["Accept-Encoding"] == "identity"
    assert body == b'{"ok":true}'



def test_unknown_signing_key_has_dedicated_error_type():
    from worker.github_oidc_jwt import (
        GitHubOIDCJWTError,
        UnknownGitHubOIDCSigningKeyError,
        _resolve_rs256_key,
    )

    jwks = {"keys": [{"kid": "present", "kty": "RSA", "use": "sig", "n": "AQ", "e": "Aw"}]}
    with pytest.raises(UnknownGitHubOIDCSigningKeyError):
        _resolve_rs256_key(jwks, "missing")
    assert issubclass(UnknownGitHubOIDCSigningKeyError, GitHubOIDCJWTError)


def test_cache_does_not_refresh_for_non_unknown_key_jwt_errors(monkeypatch):
    from types import SimpleNamespace
    from worker import github_oidc_jwt

    class FakeCache:
        calls = 0

        def get(self, *, force_refresh=False, timeout=3.0):
            self.calls += 1
            return SimpleNamespace(jwks={"keys": [{"kid": "key"}]})

    def fail(*args, **kwargs):
        raise github_oidc_jwt.GitHubOIDCJWTError("different wording, still not an unknown key")

    monkeypatch.setattr(github_oidc_jwt, "verify_and_validate_github_oidc_token", fail)
    cache = FakeCache()
    with pytest.raises(github_oidc_jwt.GitHubOIDCJWTError, match="different wording"):
        oidc.verify_with_cached_github_oidc_jwks("token", object(), now=1, cache=cache)
    assert cache.calls == 1



def test_expired_jwks_cache_fails_closed_when_refresh_fails(monkeypatch):
    now = [10.0]
    discovery = b'{"issuer":"https://token.actions.githubusercontent.com","jwks_uri":"https://token.actions.githubusercontent.com/keys"}'
    jwks = b'{"keys":[{"kid":"key-1","kty":"RSA","use":"sig","n":"AQ","e":"Aw"}]}'
    calls = []

    def fake_get(path, *, timeout):
        calls.append(path)
        if len(calls) > 2:
            raise oidc.GitHubOIDCJWKSError("simulated network failure")
        return (discovery if path == oidc.DISCOVERY_PATH else jwks), {"cache-control": "max-age=1"}

    monkeypatch.setattr(oidc, "_https_get", fake_get)
    cache = oidc.GitHubOIDCJWKSCache(clock=lambda: now[0])
    cached = cache.get()
    assert cached.jwks["keys"][0]["kid"] == "key-1"
    now[0] = 12.0
    with pytest.raises(oidc.GitHubOIDCJWKSError, match="simulated network failure"):
        cache.get()
    assert len(calls) == 3


def test_zero_max_age_is_not_reused(monkeypatch):
    calls = []
    discovery = b'{"issuer":"https://token.actions.githubusercontent.com","jwks_uri":"https://token.actions.githubusercontent.com/keys"}'
    jwks = b'{"keys":[{"kid":"key-1","kty":"RSA","use":"sig","n":"AQ","e":"Aw"}]}'

    def fake_get(path, *, timeout):
        calls.append(path)
        return (discovery if path == oidc.DISCOVERY_PATH else jwks), {"cache-control": "max-age=0"}

    monkeypatch.setattr(oidc, "_https_get", fake_get)
    cache = oidc.GitHubOIDCJWKSCache(clock=lambda: 5.0)
    cache.get()
    cache.get()
    assert calls == [oidc.DISCOVERY_PATH, "/keys", oidc.DISCOVERY_PATH, "/keys"]


def test_pinned_https_connection_uses_validated_ip_and_preserves_tls_hostname(monkeypatch):
    captured = {}

    class FakeSocket:
        def close(self):
            captured["raw_closed"] = True

    class FakeWrappedSocket:
        def close(self):
            captured["wrapped_closed"] = True

    wrapped = FakeWrappedSocket()

    class FakeTLSContext:
        def wrap_socket(self, raw, *, server_hostname):
            captured["raw"] = raw
            captured["server_hostname"] = server_hostname
            return wrapped

    raw = FakeSocket()
    context = FakeTLSContext()
    monkeypatch.setattr(oidc.ssl, "create_default_context", lambda: context)

    def fake_create_connection(address, timeout):
        captured["address"] = address
        captured["timeout"] = timeout
        return raw

    monkeypatch.setattr(oidc.socket, "create_connection", fake_create_connection)
    connection = oidc._PinnedHTTPSConnection(
        "token.actions.githubusercontent.com", "8.8.8.8", timeout=2.5
    )
    connection.connect()

    assert captured["address"] == ("8.8.8.8", 443)
    assert captured["timeout"] == 2.5
    assert captured["server_hostname"] == "token.actions.githubusercontent.com"
    assert connection.sock is wrapped
    connection.close()
    assert captured["wrapped_closed"] is True


def test_pinned_https_connection_closes_raw_socket_when_tls_setup_fails(monkeypatch):
    captured = {}

    class FakeSocket:
        def close(self):
            captured["closed"] = True

    class FakeTLSContext:
        def wrap_socket(self, raw, *, server_hostname):
            raise oidc.ssl.SSLError("simulated TLS failure")

    raw = FakeSocket()
    monkeypatch.setattr(oidc.ssl, "create_default_context", lambda: FakeTLSContext())
    monkeypatch.setattr(oidc.socket, "create_connection", lambda *a, **k: raw)
    connection = oidc._PinnedHTTPSConnection(
        "token.actions.githubusercontent.com", "8.8.8.8", timeout=2
    )

    with pytest.raises(oidc.ssl.SSLError):
        connection.connect()
    assert captured["closed"] is True
