"""Ed25519 control-plane signing for canonical worker job envelopes."""
from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from worker.job_authentication import (
    WorkerJobAuthenticationError,
    validate_worker_job_schema,
    worker_job_signing_bytes,
)


class WorkerJobSigningError(ValueError):
    """A job cannot be safely signed by the OMEGA control plane."""


@dataclass(frozen=True)
class SignedWorkerJobEnvelope:
    key_id: str
    job: Mapping[str, Any]
    signature: str


def sign_worker_job(
    job: Mapping[str, Any],
    private_key_pem: bytes,
    *,
    key_id: str,
) -> SignedWorkerJobEnvelope:
    """Validate the complete job schema then sign its domain-separated canonical bytes."""
    if not isinstance(key_id, str) or not key_id.isascii() or not 1 <= len(key_id) <= 128:
        raise WorkerJobSigningError("key_id must be 1-128 ASCII characters")
    if not isinstance(private_key_pem, bytes) or not private_key_pem or len(private_key_pem) > 16_384:
        raise WorkerJobSigningError("Ed25519 private key PEM is missing or oversized")
    try:
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    except (ValueError, TypeError, UnicodeError):
        raise WorkerJobSigningError("Control-plane private key PEM is invalid") from None
    if not isinstance(private_key, Ed25519PrivateKey):
        raise WorkerJobSigningError("Only Ed25519 control-plane signing keys are accepted")
    try:
        validate_worker_job_schema(job)
        signature = private_key.sign(worker_job_signing_bytes(job, key_id))
    except WorkerJobAuthenticationError as exc:
        raise WorkerJobSigningError(str(exc)) from None
    return SignedWorkerJobEnvelope(
        key_id=key_id,
        job=job,
        signature=base64.b64encode(signature).decode("ascii"),
    )


def signed_worker_job_envelope_dict(envelope: SignedWorkerJobEnvelope) -> dict[str, Any]:
    if not isinstance(envelope, SignedWorkerJobEnvelope):
        raise WorkerJobSigningError("A signed OMEGA worker job envelope is required")
    return {
        "key_id": envelope.key_id,
        "job": dict(envelope.job),
        "signature": envelope.signature,
    }
