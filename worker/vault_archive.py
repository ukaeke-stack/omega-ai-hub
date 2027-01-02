"""Bounded, fixed-origin downloader for immutable OMEGA vault GitHub archives."""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass


HOST = "codeload.github.com"
PORT = 443
MAX_COMPRESSED_BYTES = 25 * 1024 * 1024
_TIMEOUT_SECONDS = 15


class VaultArchiveDownloadError(RuntimeError):
    """A pinned OMEGA vault archive could not be downloaded safely."""


@dataclass(frozen=True)
class DownloadedVaultArchive:
    repository: str
    commit_sha: str
    archive_bytes: bytes
    sha256: str


def _validate_repository(repository: str) -> tuple[str, str]:
    if not isinstance(repository, str) or not re.fullmatch(
        r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9_.-]{1,100}", repository
    ):
        raise VaultArchiveDownloadError("Vault repository must be an owner/name identifier")
    owner, name = repository.split("/", 1)
    if owner.casefold() != "ukaeke-stack":
        raise VaultArchiveDownloadError("Only the configured OMEGA-owned vault is permitted")
    return owner, name


def _resolve_public_ip(host: str) -> str:
    try:
        answers = socket.getaddrinfo(host, PORT, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise VaultArchiveDownloadError("Vault archive DNS resolution failed") from exc
    addresses = []
    for answer in answers:
        try:
            address = ipaddress.ip_address(answer[4][0])
        except ValueError:
            raise VaultArchiveDownloadError("Vault archive DNS returned an invalid address") from None
        if not address.is_global or address.is_multicast or address.is_reserved or address.is_loopback:
            raise VaultArchiveDownloadError("Vault archive DNS returned a non-public address")
        addresses.append(str(address))
    if not addresses:
        raise VaultArchiveDownloadError("Vault archive DNS returned no addresses")
    return addresses[0]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, ip: str):
        super().__init__(host, port=PORT, timeout=_TIMEOUT_SECONDS, context=ssl.create_default_context())
        self._validated_ip = ip

    def connect(self) -> None:
        raw = socket.create_connection((self._validated_ip, PORT), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def download_vault_archive(repository: str, commit_sha: str) -> DownloadedVaultArchive:
    """Fetch a GitHub codeload tarball at an exact vault commit; reject redirects."""
    owner, name = _validate_repository(repository)
    if not isinstance(commit_sha, str) or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit_sha):
        raise VaultArchiveDownloadError("Vault commit must be a full lowercase Git SHA")
    ip = _resolve_public_ip(HOST)
    path = f"/{owner}/{name}/tar.gz/{commit_sha}"
    connection = _PinnedHTTPSConnection(HOST, ip)
    try:
        connection.request("GET", path, headers={
            "Host": HOST,
            "Accept": "application/vnd.github+json",
            "User-Agent": "OMEGA-AI-HUB-vault-archive/1",
            "Accept-Encoding": "identity",
            "Connection": "close",
        })
        response = connection.getresponse()
        if response.status != 200:
            raise VaultArchiveDownloadError(f"Vault archive host returned HTTP {response.status}")
        encoding = response.getheader("Content-Encoding")
        if encoding and encoding.lower() not in {"identity"}:
            raise VaultArchiveDownloadError("Unexpected content encoding on vault archive")
        length = response.getheader("Content-Length")
        if length is not None:
            if not re.fullmatch(r"[0-9]{1,10}", length) or int(length) > MAX_COMPRESSED_BYTES:
                raise VaultArchiveDownloadError("Vault archive exceeds the compressed size limit")
        payload = response.read(MAX_COMPRESSED_BYTES + 1)
        if len(payload) > MAX_COMPRESSED_BYTES:
            raise VaultArchiveDownloadError("Vault archive exceeds the compressed size limit")
        if length is not None and len(payload) != int(length):
            raise VaultArchiveDownloadError("Vault archive response length did not match Content-Length")
        if not payload:
            raise VaultArchiveDownloadError("Vault archive response was empty")
        return DownloadedVaultArchive(
            repository=repository,
            commit_sha=commit_sha,
            archive_bytes=payload,
            sha256=hashlib.sha256(payload).hexdigest(),
        )
    except VaultArchiveDownloadError:
        raise
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise VaultArchiveDownloadError("Vault archive HTTPS request failed") from exc
    finally:
        connection.close()
