"""Admin-only AES-256-GCM Vault inspection and secret rotation endpoints (/api/v1/vault)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Header

from app.api.deps import AppSettings, DbSession, UserActor
from app.schemas.vault import VaultRotateResponse, VaultStatusResponse
from app.services.vault_service import get_vault_status, rotate_vault_secrets

router = APIRouter(prefix="/vault", tags=["vault"])


@router.get("/status", response_model=VaultStatusResponse)
async def vault_status(
    actor: UserActor,
    session: DbSession,
    settings: AppSettings,
) -> VaultStatusResponse:
    """Return active Vault key metadata and ciphertext rotation count (admin only)."""
    return await get_vault_status(session, actor=actor, settings=settings)


@router.post("/rotate-secrets", response_model=VaultRotateResponse)
async def vault_rotate(
    actor: UserActor,
    session: DbSession,
    settings: AppSettings,
    step_up_code: Annotated[
        str | None, Header(alias="X-HostGrid-StepUp-Code", max_length=32)
    ] = None,
) -> VaultRotateResponse:
    """Re-encrypt stored Vault ciphertexts onto the active key identifier (admin + Step-Up)."""
    return await rotate_vault_secrets(
        session, actor=actor, settings=settings, step_up_code=step_up_code
    )
