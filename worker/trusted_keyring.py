"""Immutable, caller-provisioned Ed25519 trust keyring with validity and revocation."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable


_KEY_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


class TrustedWorkerKeyError(ValueError):
    """A control-plane signing key is unknown, inactive, or revoked."""


@dataclass(frozen=True)
class TrustedWorkerKey:
    key_id: str
    public_key_pem: str | bytes
    not_before: datetime
    not_after: datetime
    revoked: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.key_id, str) or not _KEY_ID.fullmatch(self.key_id):
            raise TrustedWorkerKeyError("trusted key ID is invalid")
        if not isinstance(self.public_key_pem, (str, bytes)) or not self.public_key_pem:
            raise TrustedWorkerKeyError("trusted public key material is missing")
        for value in (self.not_before, self.not_after):
            if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
                raise TrustedWorkerKeyError("trusted key validity timestamps must be timezone-aware")
        if self.not_after <= self.not_before:
            raise TrustedWorkerKeyError("trusted key validity interval is empty or reversed")
        if not isinstance(self.revoked, bool):
            raise TrustedWorkerKeyError("trusted key revoked flag must be boolean")


@dataclass(frozen=True)
class TrustedWorkerKeyring:
    """Immutable key set; callers remain responsible for secure provisioning."""

    keys: tuple[TrustedWorkerKey, ...]

    def __post_init__(self) -> None:
        normalized = tuple(self.keys)
        if any(not isinstance(key, TrustedWorkerKey) for key in normalized):
            raise TrustedWorkerKeyError("keyring entries must be TrustedWorkerKey values")
        identifiers = [key.key_id for key in normalized]
        if len(set(identifiers)) != len(identifiers):
            raise TrustedWorkerKeyError("keyring contains duplicate key IDs")
        object.__setattr__(self, "keys", normalized)

    def resolve_public_key(self, key_id: str, *, now: datetime | None = None) -> str | bytes:
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise TrustedWorkerKeyError("keyring clock must be timezone-aware")
        current = current.astimezone(timezone.utc)
        key = next((item for item in self.keys if item.key_id == key_id), None)
        if key is None:
            raise TrustedWorkerKeyError("signing key is not trusted")
        if key.revoked:
            raise TrustedWorkerKeyError("signing key has been revoked")
        if current < key.not_before or current >= key.not_after:
            raise TrustedWorkerKeyError("signing key is outside its validity period")
        return key.public_key_pem
