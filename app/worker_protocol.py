"""Pure worker-protocol primitives; no job execution or HTTP worker API is enabled."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass


WORKER_STATES = frozenset({
    "queued", "claimed", "building", "scanning", "testing",
    "succeeded", "failed", "cancelled",
})
TERMINAL_STATES = frozenset({"succeeded", "failed", "cancelled"})
_ALLOWED_TRANSITIONS = {
    "queued": frozenset({"claimed", "cancelled", "failed"}),
    "claimed": frozenset({"building", "queued", "cancelled", "failed"}),
    "building": frozenset({"scanning", "cancelled", "failed"}),
    "scanning": frozenset({"testing", "cancelled", "failed"}),
    "testing": frozenset({"succeeded", "cancelled", "failed"}),
    "succeeded": frozenset(),
    "failed": frozenset(),
    "cancelled": frozenset(),
}


class InvalidWorkerTransition(ValueError):
    """Raised when a worker state transition violates the protocol."""


@dataclass(frozen=True)
class LeaseCredential:
    """Raw token is returned once; only token_sha256 is persisted."""
    token: str
    token_sha256: str


def issue_lease_credential() -> LeaseCredential:
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return LeaseCredential(token=token, token_sha256=digest)


def lease_token_matches(candidate: str, stored_sha256: str) -> bool:
    if not isinstance(candidate, str) or not isinstance(stored_sha256, str):
        return False
    if len(stored_sha256) != 64:
        return False
    candidate_digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
    return hmac.compare_digest(candidate_digest, stored_sha256)


def validate_worker_transition(current: str, target: str) -> None:
    if current not in WORKER_STATES or target not in WORKER_STATES:
        raise InvalidWorkerTransition("Unknown worker state")
    if target not in _ALLOWED_TRANSITIONS[current]:
        raise InvalidWorkerTransition(f"Transition {current!r} -> {target!r} is not allowed")


def lease_generation_matches(presented: int, current: int) -> bool:
    """Fence stale workers; generations must be positive and exactly equal."""
    return (
        isinstance(presented, int) and not isinstance(presented, bool)
        and isinstance(current, int) and not isinstance(current, bool)
        and presented > 0 and current > 0 and presented == current
    )
