"""AES-256-GCM secret vault with versioned keyring rotation and memory zeroization."""

from __future__ import annotations

import base64
import binascii
import json
import re
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING, Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.errors import DomainError

if TYPE_CHECKING:
    from app.core.config import Settings

_KID_RE = re.compile(r"^[a-zA-Z0-9._-]{1,32}$")
_HKDF_SALT = b"hostgrid-vault-v1"
_HKDF_INFO = b"hostgrid:vault:derived-k1"
_NONCE_LEN = 12
_KEY_LEN = 32


class VaultError(DomainError):
    """Fail-secure error raised when Vault key configuration or AEAD verification fails."""

    def __init__(self, detail: str, *, status_code: int = 500) -> None:
        super().__init__(
            status_code=status_code,
            title="Vault Security Error",
            detail=detail,
            error_type="urn:hostgrid:error:vault",
        )


@contextmanager
def ephemeral_secret_buffer(raw_bytes: bytes | bytearray) -> Iterator[bytearray]:
    """Expose mutable bytearray and zero all bytes in place when exiting context."""
    buf = raw_bytes if isinstance(raw_bytes, bytearray) else bytearray(raw_bytes)
    try:
        yield buf
    finally:
        for idx in range(len(buf)):
            buf[idx] = 0


def _decode_b64_key(kid: str, value_b64: object) -> bytearray:
    if not isinstance(value_b64, str) or not value_b64.strip():
        raise ValueError(f"Vault key '{kid}' must be a non-empty base64 string.")
    try:
        raw = base64.b64decode(value_b64.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Vault key '{kid}' is not valid base64.") from exc
    if len(raw) != _KEY_LEN:
        raise ValueError(f"Vault key '{kid}' must decode to exactly 32 bytes (256 bits).")
    return bytearray(raw)


def _encode_validated_key(raw_kid: object, raw_val: object) -> tuple[str, str]:
    if not isinstance(raw_kid, str) or not _KID_RE.match(raw_kid):
        raise ValueError("Vault key id must match [a-zA-Z0-9._-]{1,32}.")
    with ephemeral_secret_buffer(_decode_b64_key(raw_kid, raw_val)) as key_buf:
        return raw_kid, base64.b64encode(key_buf).decode("ascii")


def parse_keyring_json(active_kid: str, raw_json: str) -> dict[str, str]:
    """Parse and validate a Vault keyring JSON mapping {kid: base64_256bit_key}."""
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ValueError("HOSTGRID_VAULT_KEYRING_JSON must be valid JSON.") from exc
    if not isinstance(parsed, dict) or not parsed:
        raise ValueError("HOSTGRID_VAULT_KEYRING_JSON must be a non-empty JSON object.")

    clean = dict(_encode_validated_key(k, v) for k, v in parsed.items())
    if active_kid not in clean:
        raise ValueError(f"Active Vault key id '{active_kid}' is missing from keyring.")
    return clean


class VaultCryptoEnvelope:
    """Versioned AES-256-GCM keyring envelope (`v1:{kid}:{b64}`) with AAD scope binding."""

    def __init__(
        self,
        active_kid: str,
        keyring_b64: dict[str, str],
        *,
        key_source: Literal["keyring", "hkdf_derived"] = "keyring",
    ) -> None:
        if not _KID_RE.match(active_kid) or active_kid not in keyring_b64:
            raise VaultError("Fail-secure abort: active Vault kid missing or invalid.")
        self._keyring_b64: dict[str, str] = {}
        for kid, val in keyring_b64.items():
            if not _KID_RE.match(kid):
                raise VaultError("Invalid Vault key identifier in keyring.")
            try:
                with ephemeral_secret_buffer(_decode_b64_key(kid, val)) as key_buf:
                    self._keyring_b64[kid] = base64.b64encode(key_buf).decode("ascii")
            except ValueError as exc:
                raise VaultError(str(exc)) from exc
        self._active_kid = active_kid
        self._key_source: Literal["keyring", "hkdf_derived"] = key_source

    @classmethod
    def from_settings(cls, settings: Settings) -> VaultCryptoEnvelope:
        """Instantiate Vault from explicit keyring JSON or HKDF-derived fallback key."""
        raw_keyring = settings.hostgrid_vault_keyring_json.strip()
        if raw_keyring:
            try:
                parsed = parse_keyring_json(settings.hostgrid_vault_active_kid, raw_keyring)
            except ValueError as exc:
                raise VaultError(str(exc)) from exc
            return cls(
                active_kid=settings.hostgrid_vault_active_kid,
                keyring_b64=parsed,
                key_source="keyring",
            )

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=_KEY_LEN,
            salt=_HKDF_SALT,
            info=_HKDF_INFO,
        )
        derived = hkdf.derive(settings.hostgrid_jwt_secret.encode("utf-8"))
        with ephemeral_secret_buffer(derived) as key_buf:
            kid = settings.hostgrid_vault_active_kid
            b64_key = base64.b64encode(key_buf).decode("ascii")
            return cls(active_kid=kid, keyring_b64={kid: b64_key}, key_source="hkdf_derived")

    @property
    def active_kid(self) -> str:
        """Return currently active encryption key identifier."""
        return self._active_kid

    @property
    def keyring_kids(self) -> tuple[str, ...]:
        """Return sorted key identifiers configured in keyring (never key material)."""
        return tuple(sorted(self._keyring_b64))

    @property
    def key_source(self) -> Literal["keyring", "hkdf_derived"]:
        """Return origin mode of the Vault encryption keys."""
        return self._key_source

    @staticmethod
    def envelope_kid(envelope: str) -> str:
        """Extract key identifier from a versioned Vault envelope."""
        parts = envelope.split(":", 2)
        if len(parts) != 3 or parts[0] != "v1" or not _KID_RE.match(parts[1]) or not parts[2]:
            raise VaultError("Invalid or unsupported Vault ciphertext envelope.")
        return parts[1]

    def _aad(self, scope: str, purpose: str) -> bytes:
        return f"{scope}:{purpose}".encode()

    def _open_key(self, kid: str) -> bytearray:
        raw_val = self._keyring_b64.get(kid)
        if raw_val is None:
            raise VaultError(f"Unknown Vault key identifier '{kid}'.")
        return _decode_b64_key(kid, raw_val)

    def encrypt(self, plaintext: bytes | bytearray, *, scope: str, purpose: str) -> str:
        """Encrypt secret bytes using AES-256-GCM under active_kid and authenticated scope."""
        nonce = secrets.token_bytes(_NONCE_LEN)
        aad = self._aad(scope, purpose)
        with ephemeral_secret_buffer(self._open_key(self._active_kid)) as key_buf:
            sealed = AESGCM(key_buf).encrypt(nonce, plaintext, aad)
        payload = base64.urlsafe_b64encode(nonce + sealed).decode("ascii")
        return f"v1:{self._active_kid}:{payload}"

    def decrypt(self, envelope: str, *, scope: str, purpose: str) -> bytearray:
        """Decrypt and authenticate Vault envelope into a mutable bytearray buffer."""
        kid = self.envelope_kid(envelope)
        _, _, payload_b64 = envelope.split(":", 2)
        try:
            raw = base64.urlsafe_b64decode(payload_b64.encode("ascii"))
        except (binascii.Error, ValueError) as exc:
            raise VaultError("Malformed Vault ciphertext payload.") from exc
        if len(raw) <= _NONCE_LEN + 16:
            raise VaultError("Truncated Vault ciphertext payload.")
        nonce, ciphertext = raw[:_NONCE_LEN], raw[_NONCE_LEN:]
        aad = self._aad(scope, purpose)
        with ephemeral_secret_buffer(self._open_key(kid)) as key_buf:
            try:
                return bytearray(AESGCM(key_buf).decrypt(nonce, ciphertext, aad))
            except InvalidTag as exc:
                raise VaultError("Vault authentication tag verification failed.") from exc

    def rotate_ciphertext(self, envelope: str, *, scope: str, purpose: str) -> str:
        """Re-encrypt an existing Vault envelope onto the active key identifier."""
        with ephemeral_secret_buffer(self.decrypt(envelope, scope=scope, purpose=purpose)) as buf:
            return self.encrypt(buf, scope=scope, purpose=purpose)
