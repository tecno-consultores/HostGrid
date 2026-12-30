"""Admin-only AES-256-GCM Vault inspection and keyring rotation service."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.rbac import ADMIN_ONLY, ActorContext, require_roles
from app.core.vault import VaultCryptoEnvelope
from app.db.models import AlertWebhook, User
from app.schemas.vault import VaultRotateResponse, VaultStatusResponse
from app.services.alerts_service import ALERT_WEBHOOK_VAULT_PURPOSE
from app.services.mfa_service import MFA_VAULT_PURPOSE, require_step_up_mfa
from app.services.worm import append_audit_log


def _inspect_user_counts(vault: VaultCryptoEnvelope, users: list[User]) -> tuple[int, int]:
    protected = 0
    needs_rotation = 0
    for user in users:
        for raw in (user.mfa_secret_encrypted, user.mfa_pending_secret_encrypted):
            if not raw:
                continue
            protected += 1
            if vault.envelope_kid(raw) != vault.active_kid:
                needs_rotation += 1
    return protected, needs_rotation


def _inspect_webhook_counts(
    vault: VaultCryptoEnvelope, webhooks: list[AlertWebhook]
) -> tuple[int, int]:
    protected = 0
    needs_rotation = 0
    for hook in webhooks:
        if not hook.secret_encrypted:
            continue
        protected += 1
        if vault.envelope_kid(hook.secret_encrypted) != vault.active_kid:
            needs_rotation += 1
    return protected, needs_rotation


async def get_vault_status(
    session: AsyncSession,
    *,
    actor: ActorContext,
    settings: Settings,
) -> VaultStatusResponse:
    """Return active Vault key metadata and ciphertext rotation backlog (admin only)."""
    require_roles(actor, ADMIN_ONLY)
    vault = VaultCryptoEnvelope.from_settings(settings)
    users = list((await session.execute(select(User))).scalars().all())
    webhooks = list((await session.execute(select(AlertWebhook))).scalars().all())
    u_prot, u_rot = _inspect_user_counts(vault, users)
    w_prot, w_rot = _inspect_webhook_counts(vault, webhooks)
    return VaultStatusResponse(
        active_kid=vault.active_kid,
        keyring_kids=list(vault.keyring_kids),
        key_source=vault.key_source,
        protected_secrets_count=u_prot + w_prot,
        needs_rotation_count=u_rot + w_rot,
    )


def _rotate_attr(vault: VaultCryptoEnvelope, user: User, attr: str) -> tuple[int, int]:
    raw = getattr(user, attr)
    if not raw:
        return 0, 0
    if vault.envelope_kid(raw) == vault.active_kid:
        return 0, 1
    setattr(
        user,
        attr,
        vault.rotate_ciphertext(raw, scope=str(user.id), purpose=MFA_VAULT_PURPOSE),
    )
    return 1, 0


def _rotate_user_envelopes(vault: VaultCryptoEnvelope, user: User) -> tuple[int, int]:
    rot_sec, cur_sec = _rotate_attr(vault, user, "mfa_secret_encrypted")
    rot_pend, cur_pend = _rotate_attr(vault, user, "mfa_pending_secret_encrypted")
    return rot_sec + rot_pend, cur_sec + cur_pend


def _rotate_webhook_envelope(vault: VaultCryptoEnvelope, hook: AlertWebhook) -> tuple[int, int]:
    if not hook.secret_encrypted:
        return 0, 0
    if vault.envelope_kid(hook.secret_encrypted) == vault.active_kid:
        return 0, 1
    hook.secret_encrypted = vault.rotate_ciphertext(
        hook.secret_encrypted,
        scope=str(hook.id),
        purpose=ALERT_WEBHOOK_VAULT_PURPOSE,
    )
    return 1, 0


async def _load_users_for_rotation(session: AsyncSession) -> list[User]:
    stmt = select(User).order_by(User.id)
    if session.get_bind().dialect.name == "postgresql":
        stmt = stmt.with_for_update(key_share=True)
    return list((await session.execute(stmt)).scalars().all())


async def _load_webhooks_for_rotation(session: AsyncSession) -> list[AlertWebhook]:
    stmt = select(AlertWebhook).order_by(AlertWebhook.id)
    if session.get_bind().dialect.name == "postgresql":
        stmt = stmt.with_for_update(key_share=True)
    return list((await session.execute(stmt)).scalars().all())


async def rotate_vault_secrets(
    session: AsyncSession,
    *,
    actor: ActorContext,
    settings: Settings,
    step_up_code: str | None = None,
) -> VaultRotateResponse:
    """Re-encrypt stale Vault ciphertexts onto the active key identifier (admin + Step-Up)."""
    require_roles(actor, ADMIN_ONLY)
    vault = VaultCryptoEnvelope.from_settings(settings)
    users = await _load_users_for_rotation(session)
    webhooks = await _load_webhooks_for_rotation(session)
    await require_step_up_mfa(
        session,
        actor=actor,
        settings=settings,
        step_up_code=step_up_code,
        action_name="vault.rotate_secrets",
        resource_type="vault",
        resource_id=vault.active_kid,
    )
    rotated_total = 0
    current_total = 0
    for user in users:
        rot, cur = _rotate_user_envelopes(vault, user)
        rotated_total += rot
        current_total += cur
    for hook in webhooks:
        rot, cur = _rotate_webhook_envelope(vault, hook)
        rotated_total += rot
        current_total += cur

    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="vault.secrets_rotated",
        resource_type="vault",
        resource_id=vault.active_kid,
        details={"rotated_count": rotated_total, "already_current_count": current_total},
    )
    await session.commit()
    return VaultRotateResponse(
        active_kid=vault.active_kid,
        rotated_count=rotated_total,
        already_current_count=current_total,
    )
