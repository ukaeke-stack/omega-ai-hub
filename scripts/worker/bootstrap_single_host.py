"""Bootstrap a single OMEGA mTLS worker and its short-lived certificate identity.

Run once as root on the single-node control-plane/worker host. It refuses to
overwrite existing PKI material or an existing worker registration.
"""
from __future__ import annotations

import argparse
import os
import re
import pwd
import sqlite3
import sys
import uuid
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.migrations import migrate_database
from worker.identity_registry import register_worker, register_worker_certificate


def _reject_symlink_path(path: Path) -> None:
    candidate = Path(os.path.abspath(path))
    for item in (candidate, *candidate.parents):
        if item.is_symlink():
            raise SystemExit(f"Refusing symlink in bootstrap path: {item}")


def _write_file(path: Path, data: bytes, mode: int, uid: int, gid: int) -> None:
    _reject_symlink_path(path.parent)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def _private_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _public_pem(key) -> bytes:
    return key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _leaf_certificate(*, subject, issuer, public_key, ca_key, now, not_after,
                      san, eku, is_ca=False) -> x509.Certificate:
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before((now - timedelta(seconds=30)).replace(tzinfo=None))
        .not_valid_after(not_after.replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), critical=True)
        .add_extension(x509.SubjectAlternativeName([san]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=is_ca,
                crl_sign=is_ca, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker-api-hostname", required=True)
    parser.add_argument("--database", default="/var/lib/omega-hub/omega_hub.db")
    parser.add_argument("--pki-dir", default="/etc/omega-hub/pki")
    parser.add_argument("--worker-identity-dir", default="/var/lib/omega-worker/identity")
    parser.add_argument("--worker-id", default="omega-worker-01")
    parser.add_argument("--pool", default="ci-ephemeral")
    parser.add_argument("--registered-by", default="single-host-bootstrap")
    parser.add_argument("--signing-key-id", default="omega-agent-reach-v1")
    args = parser.parse_args()

    if os.geteuid() != 0:
        raise SystemExit("Run this bootstrap once as root")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", args.worker_id):
        raise SystemExit("Worker ID must be a canonical lowercase ASCII identifier")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", args.pool):
        raise SystemExit("Worker pool must be a canonical lowercase ASCII identifier")
    if not args.worker_api_hostname or not args.worker_api_hostname.isascii() or any(ch.isspace() for ch in args.worker_api_hostname):
        raise SystemExit("Worker API hostname must be a non-empty ASCII DNS name or IP address")
    try:
        ip_address(args.worker_api_hostname)
    except ValueError:
        hostname = args.worker_api_hostname.rstrip(".")
        if (
            len(hostname) > 253
            or not hostname
            or any(
                not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                for label in hostname.split(".")
            )
        ):
            raise SystemExit("Worker API hostname is not a valid DNS name")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", args.signing_key_id):
        raise SystemExit("Signing key ID is invalid")
    if not args.registered_by.strip() or len(args.registered_by) > 160:
        raise SystemExit("registered-by audit identity is invalid")
    hub_user = pwd.getpwnam("omega-hub")
    worker_user = pwd.getpwnam("omega-worker")
    pki_dir = Path(args.pki_dir)
    identity_dir = Path(args.worker_identity_dir)
    database = Path(args.database)
    _reject_symlink_path(pki_dir)
    _reject_symlink_path(identity_dir)
    _reject_symlink_path(database.parent)
    _reject_symlink_path(database)
    if pki_dir.exists() and any(pki_dir.iterdir()):
        raise SystemExit("PKI directory is not empty; refusing to overwrite credentials")
    if identity_dir.exists() and any(identity_dir.iterdir()):
        raise SystemExit("Worker identity directory is not empty; refusing to overwrite credentials")

    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OMEGA Worker CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before((now - timedelta(days=1)).replace(tzinfo=None))
        .not_valid_after((now + timedelta(days=3650)).replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    server_key = ec.generate_private_key(ec.SECP256R1())
    try:
        server_san = x509.IPAddress(ip_address(args.worker_api_hostname))
    except ValueError:
        server_san = x509.DNSName(args.worker_api_hostname)
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.worker_api_hostname)])
    server_cert = _leaf_certificate(
        subject=server_name, issuer=ca_name, public_key=server_key.public_key(),
        ca_key=ca_key, now=now, not_after=now + timedelta(days=365),
        san=server_san, eku=ExtendedKeyUsageOID.SERVER_AUTH,
    )

    worker_key = ec.generate_private_key(ec.SECP256R1())
    worker_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.worker_id)])
    worker_cert = _leaf_certificate(
        subject=worker_name, issuer=ca_name, public_key=worker_key.public_key(),
        ca_key=ca_key, now=now, not_after=now + timedelta(minutes=15),
        san=x509.UniformResourceIdentifier(f"spiffe://omega/worker/{args.worker_id}"),
        eku=ExtendedKeyUsageOID.CLIENT_AUTH,
    )

    signing_key = ed25519.Ed25519PrivateKey.generate()
    generation_name = "generation-" + uuid.uuid4().hex
    generation = identity_dir / generation_name

    pki_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
    os.chown(pki_dir, hub_user.pw_uid, worker_user.pw_gid)
    os.chmod(pki_dir, 0o750)
    _write_file(pki_dir / "worker-ca.key", _private_pem(ca_key), 0o600, hub_user.pw_uid, hub_user.pw_gid)
    _write_file(pki_dir / "worker-ca.crt", ca_cert.public_bytes(serialization.Encoding.PEM), 0o640, hub_user.pw_uid, worker_user.pw_gid)
    _write_file(pki_dir / "worker-api.key", _private_pem(server_key), 0o600, hub_user.pw_uid, hub_user.pw_gid)
    _write_file(pki_dir / "worker-api.crt", server_cert.public_bytes(serialization.Encoding.PEM), 0o640, hub_user.pw_uid, worker_user.pw_gid)
    _write_file(pki_dir / "job-signing-private.pem", _private_pem(signing_key), 0o600, hub_user.pw_uid, hub_user.pw_gid)
    _write_file(pki_dir / "job-signing-public.pem", _public_pem(signing_key.public_key()), 0o640, worker_user.pw_uid, worker_user.pw_gid)

    generation.mkdir(parents=True, mode=0o700)
    os.chown(identity_dir, worker_user.pw_uid, worker_user.pw_gid)
    os.chmod(identity_dir, 0o700)
    os.chown(generation, worker_user.pw_uid, worker_user.pw_gid)
    os.chmod(generation, 0o700)
    _write_file(generation / "client.crt", worker_cert.public_bytes(serialization.Encoding.PEM), 0o600, worker_user.pw_uid, worker_user.pw_gid)
    _write_file(generation / "client.key", _private_pem(worker_key), 0o600, worker_user.pw_uid, worker_user.pw_gid)
    os.symlink(generation_name, identity_dir / "current")
    os.chown(identity_dir / "current", worker_user.pw_uid, worker_user.pw_gid)

    database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chown(database.parent, hub_user.pw_uid, hub_user.pw_gid)
    os.chmod(database.parent, 0o700)
    connection = sqlite3.connect(database)
    try:
        connection.row_factory = sqlite3.Row
        migrate_database(connection, now=now)
        register_worker(
            connection, args.worker_id, args.pool,
            ["public-web-github-read"], args.registered_by, now=now,
        )
        register_worker_certificate(
            connection, args.worker_id,
            worker_cert.fingerprint(hashes.SHA256()).hex(),
            now - timedelta(seconds=30), now + timedelta(minutes=14, seconds=30), now=now,
        )
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
    os.chown(database, hub_user.pw_uid, hub_user.pw_gid)
    os.chmod(database, 0o600)

    print("OMEGA worker identity provisioned.")
    print(f"Worker ID: {args.worker_id}")
    print(f"Worker pool: {args.pool}")
    print(f"Capability pack: public-web-github-read")
    print(f"Worker certificate fingerprint: {worker_cert.fingerprint(hashes.SHA256()).hex()}")
    print(f"Certificate expires: {(now + timedelta(minutes=14, seconds=30)).isoformat()}")
    print(f"Signing key ID: {args.signing_key_id}")
    print("Private key material was written with owner-only permissions.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
