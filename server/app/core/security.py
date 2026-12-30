"""Cryptographic primitives: Argon2id, JWT, SHA-256, HMAC, and Ed25519."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.errors import DomainError

_PASSWORD_HASHER = PasswordHasher()
_DUMMY_PASSWORD_HASH: str = _PASSWORD_HASHER.hash(secrets.token_hex(24))


def utc_now() -> datetime:
    """Return current UTC datetime."""
    return datetime.now(UTC)


def format_rfc3339(dt: datetime) -> str:
    """Format datetime as UTC RFC 3339 with millisecond precision."""
    normalized = dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    ms = normalized.microsecond // 1000
    return f"{normalized.strftime('%Y-%m-%dT%H:%M:%S')}.{ms:03d}Z"


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize payload into deterministic sorted-key UTF-8 JSON bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    """Compute lowercase hexadecimal SHA-256 digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def generate_prefixed_token(prefix: str) -> str:
    """Generate a cryptographically secure token with prefix and 32 random bytes."""
    return f"{prefix}{secrets.token_hex(32)}"


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _PASSWORD_HASHER.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    try:
        return _PASSWORD_HASHER.verify(password_hash, password)
    except (Argon2Error, InvalidHashError, ValueError):
        return False


def verify_password_constant_time(password: str, password_hash: str | None) -> bool:
    """Verify password executing real Argon2id even when account hash is absent."""
    target = password_hash or _DUMMY_PASSWORD_HASH
    matched = verify_password(password, target)
    return bool(password_hash) and matched


def create_access_token(
    *,
    user_id: UUID,
    username: str,
    role: str,
    secret: str,
    expire_minutes: int,
    token_version: int = 1,
    session_started_at: int | None = None,
    max_exp_ts: int | None = None,
) -> tuple[str, datetime]:
    """Create a signed HS256 JWT access token and return (token, expires_at)."""
    now = utc_now()
    now_ts = int(now.timestamp())
    exp_ts = now_ts + (expire_minutes * 60)
    if max_exp_ts is not None:
        exp_ts = min(exp_ts, max_exp_ts)
    expires_at = datetime.fromtimestamp(exp_ts, tz=UTC)
    claims = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "tv": token_version,
        "iat": now_ts,
        "sat": session_started_at if session_started_at is not None else now_ts,
        "exp": exp_ts,
        "jti": str(uuid4()),
    }
    token = jwt.encode(claims, secret, algorithm="HS256")
    return token, expires_at


def decode_access_token(token: str, secret: str) -> dict[str, Any]:
    """Decode and validate an HS256 JWT access token."""
    try:
        decoded: dict[str, Any] = jwt.decode(token, secret, algorithms=["HS256"])
        return decoded
    except jwt.PyJWTError as exc:
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="Invalid or expired authentication token.",
            error_type="urn:hostgrid:error:auth",
        ) from exc


def sign_ed25519_b64(privkey_b64: str, message: bytes) -> str:
    """Sign message bytes using a raw 32-byte base64-encoded Ed25519 private key."""
    raw = base64.b64decode(privkey_b64, validate=True)
    key = Ed25519PrivateKey.from_private_bytes(raw)
    return base64.b64encode(key.sign(message)).decode("ascii")


def verify_ed25519_b64(pubkey_b64: str, message: bytes, signature_b64: str) -> bool:
    """Verify a base64 Ed25519 signature over message bytes."""
    try:
        pub_raw = base64.b64decode(pubkey_b64, validate=True)
        sig_raw = base64.b64decode(signature_b64.strip(), validate=True)
        pubkey = Ed25519PublicKey.from_public_bytes(pub_raw)
        pubkey.verify(sig_raw, message)
        return True
    except (ValueError, InvalidSignature):
        return False


_BUNDLE_HMAC_HKDF_SALT = b"hostgrid-bundle-hmac-v1"
_BUNDLE_HMAC_HKDF_INFO = b"hostgrid:bundle:hmac_host:v1"


def derive_bundle_hmac_key(credential_hash: str) -> bytes:
    """Derive a domain-separated 256-bit HMAC key from host credential_hash via HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_BUNDLE_HMAC_HKDF_SALT,
        info=_BUNDLE_HMAC_HKDF_INFO,
    )
    return hkdf.derive(credential_hash.encode("utf-8"))


def verify_hmac_sha256_b64(
    key_material: bytes | str,
    message: bytes,
    signature_b64: str,
) -> bool:
    """Verify a base64 HMAC-SHA256 digest in constant time."""
    raw_key = key_material.encode("utf-8") if isinstance(key_material, str) else key_material
    expected = hmac.new(raw_key, message, hashlib.sha256).digest()
    try:
        provided = base64.b64decode(signature_b64.strip(), validate=True)
    except ValueError:
        return False
    return hmac.compare_digest(expected, provided)
