"""Verify signed worker jobs against pinned Ed25519 control-plane keys.

Signatures cover canonical JSON bytes for the complete job object. This module
does not provide durable replay protection or authenticate the worker transport.
"""
from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError
from worker.trusted_keyring import TrustedWorkerKeyError, TrustedWorkerKeyring


class WorkerJobAuthenticationError(ValueError):
    """A signed worker job is malformed, untrusted, or invalid."""


@dataclass(frozen=True)
class AuthenticatedWorkerJob:
    job: Mapping[str, Any]
    key_id: str
    canonical_payload: bytes


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise WorkerJobAuthenticationError("JSON contains a duplicate object key")
        result[key] = value
    return result


def _validate_json_value(value: Any) -> None:
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise WorkerJobAuthenticationError("JSON numbers must be finite")
        return
    if isinstance(value, list):
        for item in value:
            _validate_json_value(item)
        return
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise WorkerJobAuthenticationError("JSON object keys must be strings")
        for item in value.values():
            _validate_json_value(item)
        return
    raise WorkerJobAuthenticationError("job contains a non-JSON value")


def canonical_worker_job_bytes(job: Mapping[str, Any]) -> bytes:
    if not isinstance(job, Mapping):
        raise WorkerJobAuthenticationError("job must be a JSON object")
    _validate_json_value(job)
    try:
        return json.dumps(
            job,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        raise WorkerJobAuthenticationError("job cannot be encoded as canonical JSON") from None


def worker_job_signing_bytes(job: Mapping[str, Any], key_id: str) -> bytes:
    """Domain-separate signatures and bind the selected key ID to the job."""
    if not isinstance(key_id, str) or not key_id.isascii() or not 1 <= len(key_id) <= 128:
        raise WorkerJobAuthenticationError("key_id must be 1-128 ASCII characters")
    return b"OMEGA-AI-HUB-WORKER-JOB-V1" + bytes((0,)) + key_id.encode("ascii") + bytes((0,)) + canonical_worker_job_bytes(job)


def validate_worker_job_schema(
    job: Mapping[str, Any],
    *,
    schema_path: str | Path | None = None,
) -> None:
    # Reject non-JSON Python objects before jsonschema can stringify them in
    # an error message; signatures are defined only over canonical JSON.
    canonical_worker_job_bytes(job)
    path = Path(schema_path) if schema_path is not None else Path(__file__).with_name("worker-job-v1.schema.json")
    try:
        schema = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema, format_checker=FormatChecker())
        errors = sorted(validator.iter_errors(job), key=lambda error: list(map(str, error.absolute_path)))
    except (OSError, json.JSONDecodeError, SchemaError):
        raise WorkerJobAuthenticationError("worker job schema is unavailable or invalid") from None
    if errors:
        first = errors[0]
        location = ".".join(str(part) for part in first.absolute_path) or "$"
        raise WorkerJobAuthenticationError(f"worker job schema violation at {location}: {first.message[:240]}")


def _load_ed25519_public_key(value: str | bytes) -> Ed25519PublicKey:
    if isinstance(value, str):
        try:
            value = value.encode("ascii", "strict")
        except UnicodeEncodeError:
            raise WorkerJobAuthenticationError("trusted public key PEM must be ASCII") from None
    if not isinstance(value, bytes):
        raise WorkerJobAuthenticationError("trusted key must be PEM bytes or text")
    try:
        key = serialization.load_pem_public_key(value)
    except (ValueError, TypeError, UnicodeError):
        raise WorkerJobAuthenticationError("trusted public key is not valid PEM") from None
    if not isinstance(key, Ed25519PublicKey):
        raise WorkerJobAuthenticationError("only Ed25519 control-plane keys are accepted")
    return key


def verify_signed_worker_job(
    envelope: Mapping[str, Any],
    trusted_public_keys: Mapping[str, str | bytes] | TrustedWorkerKeyring,
    *,
    schema_path: str | Path | None = None,
    now=None,
) -> AuthenticatedWorkerJob:
    """Schema-check then verify a key-bound signature over the complete canonical job."""
    if not isinstance(envelope, Mapping) or set(envelope) != {"key_id", "job", "signature"}:
        raise WorkerJobAuthenticationError("signed envelope must contain exactly key_id, job and signature")
    key_id = envelope.get("key_id")
    signature_text = envelope.get("signature")
    job = envelope.get("job")
    if not isinstance(key_id, str) or not key_id.isascii() or not 1 <= len(key_id) <= 128:
        raise WorkerJobAuthenticationError("key_id is invalid")
    if isinstance(trusted_public_keys, TrustedWorkerKeyring):
        try:
            public_key_pem = trusted_public_keys.resolve_public_key(key_id, now=now)
        except TrustedWorkerKeyError as exc:
            raise WorkerJobAuthenticationError(str(exc)) from None
    elif isinstance(trusted_public_keys, Mapping) and key_id in trusted_public_keys:
        public_key_pem = trusted_public_keys[key_id]
    else:
        raise WorkerJobAuthenticationError("signing key is not trusted")
    if not isinstance(signature_text, str) or not 1 <= len(signature_text) <= 256:
        raise WorkerJobAuthenticationError("signature must be base64 text")
    try:
        signature = base64.b64decode(signature_text, validate=True)
    except (binascii.Error, ValueError):
        raise WorkerJobAuthenticationError("signature is not valid base64") from None
    if len(signature) != 64:
        raise WorkerJobAuthenticationError("Ed25519 signature must be exactly 64 bytes")

    validate_worker_job_schema(job, schema_path=schema_path)
    payload = canonical_worker_job_bytes(job)
    public_key = _load_ed25519_public_key(public_key_pem)
    try:
        public_key.verify(signature, worker_job_signing_bytes(job, key_id))
    except InvalidSignature:
        raise WorkerJobAuthenticationError("worker job signature verification failed") from None
    return AuthenticatedWorkerJob(job=job, key_id=key_id, canonical_payload=payload)


def verify_signed_worker_job_json(
    raw_envelope: bytes | str,
    trusted_public_keys: Mapping[str, str | bytes] | TrustedWorkerKeyring,
    *,
    schema_path: str | Path | None = None,
    now=None,
) -> AuthenticatedWorkerJob:
    """Parse a signed envelope while rejecting duplicate JSON object keys."""
    if isinstance(raw_envelope, bytes):
        try:
            raw_envelope = raw_envelope.decode("utf-8", "strict")
        except UnicodeDecodeError:
            raise WorkerJobAuthenticationError("envelope must be UTF-8 JSON") from None
    if not isinstance(raw_envelope, str):
        raise WorkerJobAuthenticationError("envelope is invalid or exceeds 1 MiB")
    try:
        if len(raw_envelope.encode("utf-8", "strict")) > 1_048_576:
            raise WorkerJobAuthenticationError("envelope is invalid or exceeds 1 MiB")
    except UnicodeEncodeError:
        raise WorkerJobAuthenticationError("envelope must contain valid Unicode") from None
    try:
        envelope = json.loads(raw_envelope, object_pairs_hook=_reject_duplicate_pairs)
    except WorkerJobAuthenticationError:
        raise
    except (json.JSONDecodeError, UnicodeError):
        raise WorkerJobAuthenticationError("envelope is not valid JSON") from None
    return verify_signed_worker_job(envelope, trusted_public_keys, schema_path=schema_path, now=now)
