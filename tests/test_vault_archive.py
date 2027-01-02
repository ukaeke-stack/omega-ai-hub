import hashlib
import pytest

from worker import vault_archive
from worker.vault_archive import VaultArchiveDownloadError, download_vault_archive


class FakeResponse:
    def __init__(self, status=200, body=b"archive", headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}

    def getheader(self, name):
        return self.headers.get(name)

    def read(self, limit):
        return self.body[:limit]


class FakeConnection:
    def __init__(self, host, ip, response):
        self.host, self.ip, self.response = host, ip, response
        self.request_args = None
        self.closed = False

    def request(self, method, path, headers):
        self.request_args = (method, path, headers)

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


def test_download_pins_fixed_host_and_hashes_exact_bytes(monkeypatch):
    body = b"verified archive bytes"
    fake = FakeConnection("codeload.github.com", "203.0.113.10", FakeResponse(
        body=body, headers={"Content-Length": str(len(body)), "Content-Encoding": "identity"}
    ))
    monkeypatch.setattr(vault_archive, "_resolve_public_ip", lambda host: "8.8.8.8")
    monkeypatch.setattr(vault_archive, "_PinnedHTTPSConnection", lambda host, ip: fake)
    result = download_vault_archive(
        "ukaeke-stack/omega-vault-agent-reach", "a"*40
    )
    assert result.archive_bytes == body
    assert result.sha256 == hashlib.sha256(body).hexdigest()
    assert fake.request_args[0] == "GET"
    assert fake.request_args[1].endswith("a"*40)
    assert fake.request_args[2]["Host"] == "codeload.github.com"
    assert fake.closed


@pytest.mark.parametrize("repository,commit", [
    ("attacker/repo", "a"*40),
    ("ukaeke-stack/../repo", "a"*40),
    ("ukaeke-stack/repo", "not-a-sha"),
])
def test_rejects_unapproved_repository_or_invalid_commit(repository, commit):
    with pytest.raises(VaultArchiveDownloadError):
        download_vault_archive(repository, commit)


def test_rejects_redirects_and_oversized_archive(monkeypatch):
    monkeypatch.setattr(vault_archive, "_resolve_public_ip", lambda host: "8.8.8.8")
    redirect = FakeConnection("codeload.github.com", "8.8.8.8", FakeResponse(status=302))
    monkeypatch.setattr(vault_archive, "_PinnedHTTPSConnection", lambda host, ip: redirect)
    with pytest.raises(VaultArchiveDownloadError, match="HTTP 302"):
        download_vault_archive("ukaeke-stack/omega-vault-agent-reach", "a"*40)
    oversized = FakeConnection("codeload.github.com", "8.8.8.8", FakeResponse(
        body=b"x", headers={"Content-Length": str(vault_archive.MAX_COMPRESSED_BYTES+1)}
    ))
    monkeypatch.setattr(vault_archive, "_PinnedHTTPSConnection", lambda host, ip: oversized)
    with pytest.raises(VaultArchiveDownloadError, match="size limit"):
        download_vault_archive("ukaeke-stack/omega-vault-agent-reach", "a"*40)


def test_rejects_non_public_dns_answers(monkeypatch):
    monkeypatch.setattr(vault_archive.socket, "getaddrinfo",
                        lambda *args, **kwargs: [(None,None,None,None,("127.0.0.1",443))])
    with pytest.raises(VaultArchiveDownloadError, match="non-public"):
        vault_archive._resolve_public_ip("codeload.github.com")
