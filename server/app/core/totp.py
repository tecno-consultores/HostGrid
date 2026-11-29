"""RFC 6238 TOTP generator/verifier and CSPRNG one-time recovery codes."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import secrets
import struct
import time
from urllib.parse import quote
from uuid import UUID

from app.core.security import sha256_hex
from app.core.vault import VaultError, ephemeral_secret_buffer

_TOTP_CODE_RE = re.compile(r"^\d{6}$")


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Generate a CSPRNG Base32 secret (unpadded RFC 3548) for TOTP enrollment."""
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=")


def _decode_b32_secret(secret_b32: str | bytes | bytearray) -> bytearray:
    text = (
        secret_b32.decode("ascii")
        if isinstance(secret_b32, bytes | bytearray)
        else secret_b32
    )
    normalized = text.strip().replace(" ", "").upper()
    pad_len = (-len(normalized)) % 8
    try:
        raw = base64.b32decode(normalized + ("=" * pad_len), casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise VaultError("Invalid Base32 TOTP secret material.") from exc
    return bytearray(raw)


def _hotp_at_counter(key_buf: bytearray, counter: int, digits: int = 6) -> str:
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key_buf, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    truncated = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{truncated % (10**digits):0{digits}d}"


def compute_totp_code(
    secret_b32: str | bytes | bytearray,
    *,
    for_time: int | None = None,
    step_sec: int = 30,
    digits: int = 6,
) -> str:
    """Compute RFC 6238 TOTP code for a given UNIX timestamp."""
    ts = int(time.time()) if for_time is None else for_time
    counter = ts // step_sec
    with ephemeral_secret_buffer(_decode_b32_secret(secret_b32)) as key_buf:
        return _hotp_at_counter(key_buf, counter, digits=digits)


def _match_totp_step(
    key_buf: bytearray,
    cleaned: str,
    base_step: int,
    window: int,
) -> int | None:
    matched_step: int | None = None
    for delta in range(-window, window + 1):
        step = base_step + delta
        if step >= 0:
            expected = _hotp_at_counter(key_buf, step, digits=6)
            if hmac.compare_digest(cleaned, expected):
                matched_step = step
    return matched_step


def verify_totp_code(
    secret_b32: str | bytes | bytearray,
    code: str,
    *,
    for_time: int | None = None,
    step_sec: int = 30,
    window: int = 1,
    last_used_step: int | None = None,
) -> int | None:
    """Verify a 6-digit TOTP code across +/- window with RFC 6238 anti-replay guard."""
    cleaned = code.strip().replace(" ", "")
    if not _TOTP_CODE_RE.match(cleaned):
        return None
    ts = int(time.time()) if for_time is None else for_time
    base_step = ts // step_sec
    with ephemeral_secret_buffer(_decode_b32_secret(secret_b32)) as key_buf:
        matched_step = _match_totp_step(key_buf, cleaned, base_step, window)
    if matched_step is None:
        return None
    if last_used_step is not None and matched_step <= last_used_step:
        return None
    return matched_step


def build_otpauth_uri(*, secret_b32: str, username: str, issuer: str = "HostGrid") -> str:
    """Build standard otpauth:// provisioning URI compatible with authenticator apps."""
    label = f"{quote(issuer)}:{quote(username)}"
    return (
        f"otpauth://totp/{label}"
        f"?secret={quote(secret_b32)}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
    )


def generate_recovery_codes(count: int = 8) -> list[str]:
    """Generate single-use 64-bit formatted recovery codes (XXXX-XXXX-XXXX-XXXX)."""
    codes: list[str] = []
    for _ in range(count):
        hx = secrets.token_hex(8).upper()
        codes.append(f"{hx[0:4]}-{hx[4:8]}-{hx[8:12]}-{hx[12:16]}")
    return codes


def normalize_recovery_code(raw: str) -> str:
    """Canonicalize recovery code by stripping hyphens/spaces and uppercasing."""
    return raw.strip().replace("-", "").replace(" ", "").upper()


def hash_recovery_code(user_id: UUID, raw_code: str) -> str:
    """Hash recovery code scoped to a specific user UUID using SHA-256."""
    normalized = normalize_recovery_code(raw_code)
    return sha256_hex(f"mfa-recovery:{user_id}:{normalized}")
