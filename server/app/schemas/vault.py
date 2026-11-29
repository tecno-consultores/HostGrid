"""Vault AES-256-GCM keyring inspection and secret rotation schemas."""

from __future__ import annotations

from typing import Literal

from app.schemas.common import StrictBaseModel


class VaultStatusResponse(StrictBaseModel):
    """Admin-only Vault keyring status and ciphertext rotation readiness summary."""

    active_kid: str
    keyring_kids: list[str]
    key_source: Literal["keyring", "hkdf_derived"]
    protected_secrets_count: int
    needs_rotation_count: int


class VaultRotateResponse(StrictBaseModel):
    """Result summary after rotating stored encrypted secrets onto active_kid."""

    active_kid: str
    rotated_count: int
    already_current_count: int
