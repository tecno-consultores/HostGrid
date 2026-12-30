"""MFA TOTP RFC 6238 challenge lifecycle, enrollment, and step-up management service."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Literal, cast
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import DomainError
from app.core.rbac import ActorContext
from app.core.security import (
    create_access_token,
    format_rfc3339,
    sha256_hex,
    utc_now,
    verify_password,
)
from app.core.totp import (
    build_otpauth_uri,
    generate_recovery_codes,
    generate_totp_secret,
    hash_recovery_code,
    verify_totp_code,
)
from app.core.vault import VaultCryptoEnvelope, ephemeral_secret_buffer
from app.db.models import MfaChallenge, User
from app.schemas.auth import (
    MfaChallengeResponse,
    MfaCodeRequest,
    MfaConfirmResponse,
    MfaDisableRequest,
    MfaEnrollResponse,
    MfaVerifyRequest,
    TokenResponse,
    UserProfile,
)
from app.services.worm import append_audit_log

MFA_CHALLENGE_TTL_SECONDS = 300
MAX_MFA_CHALLENGE_ATTEMPTS = 5
MFA_VAULT_PURPOSE = "mfa_totp_secret"
STEP_UP_HEADER = "X-HostGrid-StepUp-Code"


def _as_utc(value: datetime) -> datetime:
    return value.astimezone(UTC) if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _user_profile(user: User) -> UserProfile:
    return UserProfile(
        id=user.id,
        username=user.username,
        email=user.email,
        role=cast(Literal["admin", "approver", "operator", "viewer"], user.role),
        is_active=user.is_active,
        mfa_enabled=user.mfa_enabled,
    )


def _issue_session_response(user: User, settings: Settings) -> TokenResponse:
    token, expires_at = create_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        secret=settings.hostgrid_jwt_secret,  # secret-scan-ignore
        expire_minutes=settings.hostgrid_jwt_expire_minutes,
        token_version=user.token_version,
    )
    return TokenResponse(
        access_token=token,
        expires_at=format_rfc3339(expires_at),
        user=_user_profile(user),
    )


def _verify_factor_against_envelope(
    *,
    vault: VaultCryptoEnvelope,
    user: User,
    encrypted_secret: str,
    code: str,
    allow_recovery: bool,
    last_used_step: int | None,
) -> tuple[bool, int | None, str | None]:
    with ephemeral_secret_buffer(
        vault.decrypt(encrypted_secret, scope=str(user.id), purpose=MFA_VAULT_PURPOSE)
    ) as secret_buf:
        matched_step = verify_totp_code(
            secret_buf,
            code,
            last_used_step=last_used_step,
        )
    if matched_step is not None:
        return True, matched_step, None
    if allow_recovery and user.mfa_recovery_hashes_json:
        candidate_hash = hash_recovery_code(user.id, code)
        if candidate_hash in user.mfa_recovery_hashes_json:
            return True, None, candidate_hash
    return False, None, None


async def issue_mfa_challenge(
    session: AsyncSession,
    *,
    user: User,
) -> MfaChallengeResponse:
    """Create a 300s single-use pre-auth MFA challenge and audit it in WORM log."""
    raw_token = secrets.token_urlsafe(32)
    expires_at = utc_now() + timedelta(seconds=MFA_CHALLENGE_TTL_SECONDS)
    challenge = MfaChallenge(
        challenge_hash=sha256_hex(raw_token),
        user_id=user.id,
        attempts=0,
        expires_at=expires_at,
    )
    session.add(challenge)
    await session.flush()
    await append_audit_log(
        session,
        actor_id=user.id,
        actor_username=user.username,
        action="auth.mfa_challenge_issued",
        resource_type="user",
        resource_id=str(user.id),
        details={"challenge_id": str(challenge.id)},
    )
    await session.commit()
    return MfaChallengeResponse(
        challenge_token=raw_token,
        challenge_expires_at=format_rfc3339(expires_at),
        username=user.username,
    )


async def _fetch_challenge_locked(session: AsyncSession, chal_hash: str) -> MfaChallenge | None:
    stmt = select(MfaChallenge).where(MfaChallenge.challenge_hash == chal_hash)
    if session.get_bind().dialect.name == "postgresql":
        stmt = stmt.with_for_update(key_share=True)
    return (await session.execute(stmt)).scalar_one_or_none()


async def _fetch_user_locked(session: AsyncSession, user_id: UUID) -> User | None:
    stmt = select(User).where(User.id == user_id)
    if session.get_bind().dialect.name == "postgresql":
        stmt = stmt.with_for_update(key_share=True)
    return (await session.execute(stmt)).scalar_one_or_none()


async def _load_valid_challenge(
    session: AsyncSession,
    challenge_token: str,
) -> tuple[MfaChallenge, User]:
    chal_hash = sha256_hex(challenge_token)
    challenge = await _fetch_challenge_locked(session, chal_hash)
    now = utc_now()
    if (
        challenge is None
        or challenge.consumed_at is not None
        or _as_utc(challenge.expires_at) <= now
        or challenge.attempts >= MAX_MFA_CHALLENGE_ATTEMPTS
    ):
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="MFA challenge is invalid, expired, or exhausted.",
            error_type="urn:hostgrid:error:mfa_challenge_invalid",
        )
    user = await _fetch_user_locked(session, challenge.user_id)
    if user is None or not user.is_active or not user.mfa_enabled or not user.mfa_secret_encrypted:
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="User MFA state is inactive.",
            error_type="urn:hostgrid:error:auth",
        )
    return challenge, user


async def _record_mfa_challenge_failure(
    session: AsyncSession,
    challenge: MfaChallenge,
    user: User,
) -> None:
    challenge.attempts += 1
    if challenge.attempts >= MAX_MFA_CHALLENGE_ATTEMPTS:
        challenge.consumed_at = utc_now()
    await append_audit_log(
        session,
        actor_id=user.id,
        actor_username=user.username,
        action="auth.mfa_failed",
        resource_type="user",
        resource_id=str(user.id),
        details={"challenge_id": str(challenge.id), "attempts": challenge.attempts},
    )
    await session.commit()


async def verify_mfa_challenge(
    session: AsyncSession,
    *,
    settings: Settings,
    payload: MfaVerifyRequest,
) -> TokenResponse:
    """Verify pre-auth MFA TOTP or recovery code and mint authenticated JWT session."""
    challenge, user = await _load_valid_challenge(session, payload.challenge_token)
    vault = VaultCryptoEnvelope.from_settings(settings)
    ok, step_used, recovery_used = _verify_factor_against_envelope(
        vault=vault,
        user=user,
        encrypted_secret=user.mfa_secret_encrypted or "",  # secret-scan-ignore
        code=payload.code,
        allow_recovery=True,
        last_used_step=user.mfa_last_totp_step,
    )
    if not ok:
        await _record_mfa_challenge_failure(session, challenge, user)
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="Invalid MFA verification code.",
            error_type="urn:hostgrid:error:mfa_invalid_code",
        )

    challenge.consumed_at = utc_now()
    if step_used is not None:
        user.mfa_last_totp_step = step_used
    if recovery_used is not None:
        user.mfa_recovery_hashes_json = [
            item for item in user.mfa_recovery_hashes_json if item != recovery_used
        ]
    user.failed_attempts = 0
    user.locked_until = None
    await append_audit_log(
        session,
        actor_id=user.id,
        actor_username=user.username,
        action="auth.mfa_verified",
        resource_type="user",
        resource_id=str(user.id),
        details={"method": "recovery_code" if recovery_used else "totp"},
    )
    await session.commit()
    return _issue_session_response(user, settings)


async def start_mfa_enrollment(
    session: AsyncSession,
    *,
    settings: Settings,
    user: User,
    actor: ActorContext,
    step_up_code: str | None = None,
) -> MfaEnrollResponse:
    """Provision a Vault-encrypted pending TOTP secret; require Step-Up if MFA is active."""
    if user.mfa_enabled:
        await require_step_up_mfa(
            session,
            actor=actor,
            settings=settings,
            step_up_code=step_up_code,
            action_name="auth.mfa_reenroll",
            resource_type="user",
            resource_id=str(user.id),
        )
    vault = VaultCryptoEnvelope.from_settings(settings)
    secret_b32 = generate_totp_secret()
    user.mfa_pending_secret_encrypted = vault.encrypt(
        secret_b32.encode("ascii"),
        scope=str(user.id),
        purpose=MFA_VAULT_PURPOSE,
    )
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="auth.mfa_enrollment_started",
        resource_type="user",
        resource_id=str(user.id),
        details={"vault_kid": vault.active_kid, "reenroll": user.mfa_enabled},
    )
    await session.commit()
    return MfaEnrollResponse(
        secret_b32=secret_b32,
        otpauth_uri=build_otpauth_uri(secret_b32=secret_b32, username=user.username),
    )


async def regenerate_recovery_codes(
    session: AsyncSession,
    *,
    settings: Settings,
    user: User,
    actor: ActorContext,
    step_up_code: str | None,
) -> MfaConfirmResponse:
    """Regenerate one-time MFA recovery codes under Step-Up MFA enforcement."""
    if not user.mfa_enabled or not user.mfa_secret_encrypted:
        raise DomainError(
            status_code=422,
            title="MFA Disabled",
            detail="MFA must be enabled before regenerating recovery codes.",
            error_type="urn:hostgrid:error:mfa_not_enabled",
        )
    await require_step_up_mfa(
        session,
        actor=actor,
        settings=settings,
        step_up_code=step_up_code,
        action_name="auth.mfa_recovery_regenerate",
        resource_type="user",
        resource_id=str(user.id),
    )
    recovery_codes = generate_recovery_codes()
    user.mfa_recovery_hashes_json = [hash_recovery_code(user.id, c) for c in recovery_codes]
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="auth.mfa_recovery_regenerated",
        resource_type="user",
        resource_id=str(user.id),
        details={"count": len(recovery_codes)},
    )
    await session.commit()
    return MfaConfirmResponse(
        recovery_codes=recovery_codes,
        session=_issue_session_response(user, settings),
    )


async def confirm_mfa_enrollment(
    session: AsyncSession,
    *,
    settings: Settings,
    user: User,
    actor: ActorContext,
    payload: MfaCodeRequest,
) -> MfaConfirmResponse:
    """Verify pending TOTP secret, activate MFA, rotate JWTs, and emit recovery codes."""
    if not user.mfa_pending_secret_encrypted:
        raise DomainError(
            status_code=422,
            title="MFA Not Initialized",
            detail="Start MFA enrollment before confirming.",
            error_type="urn:hostgrid:error:mfa_not_pending",
        )
    vault = VaultCryptoEnvelope.from_settings(settings)
    ok, step_used, _ = _verify_factor_against_envelope(
        vault=vault,
        user=user,
        encrypted_secret=user.mfa_pending_secret_encrypted,  # secret-scan-ignore
        code=payload.code,
        allow_recovery=False,
        last_used_step=None,
    )
    if not ok:
        raise DomainError(
            status_code=422,
            title="Invalid TOTP Code",
            detail="Verification code does not match the pending TOTP secret.",
            error_type="urn:hostgrid:error:mfa_invalid_code",
        )
    recovery_codes = generate_recovery_codes()
    user.mfa_secret_encrypted = user.mfa_pending_secret_encrypted
    user.mfa_pending_secret_encrypted = None
    user.mfa_enabled = True
    user.mfa_last_totp_step = step_used
    user.mfa_recovery_hashes_json = [hash_recovery_code(user.id, c) for c in recovery_codes]
    user.token_version += 1
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="auth.mfa_enabled",
        resource_type="user",
        resource_id=str(user.id),
        details={"token_version": user.token_version},
    )
    await session.commit()
    return MfaConfirmResponse(
        recovery_codes=recovery_codes,
        session=_issue_session_response(user, settings),
    )


async def _audit_mfa_disable_failure(
    session: AsyncSession,
    *,
    actor: ActorContext,
    user: User,
    reason: str,
) -> None:
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="auth.mfa_disable_failed",
        resource_type="user",
        resource_id=str(user.id),
        details={"reason": reason},
    )
    await session.commit()


async def disable_own_mfa(
    session: AsyncSession,
    *,
    settings: Settings,
    user: User,
    actor: ActorContext,
    payload: MfaDisableRequest,
) -> TokenResponse:
    """Step-up disable own MFA TOTP requiring password and valid TOTP/recovery code."""
    if not user.mfa_enabled or not user.mfa_secret_encrypted:
        raise DomainError(
            status_code=422,
            title="MFA Disabled",
            detail="MFA is not currently enabled for this account.",
            error_type="urn:hostgrid:error:mfa_not_enabled",
        )
    if not verify_password(payload.current_password, user.password_hash):
        await _audit_mfa_disable_failure(
            session, actor=actor, user=user, reason="invalid_current_password"
        )
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="Current password is incorrect.",
            error_type="urn:hostgrid:error:auth",
        )
    vault = VaultCryptoEnvelope.from_settings(settings)
    ok, _, _ = _verify_factor_against_envelope(
        vault=vault,
        user=user,
        encrypted_secret=user.mfa_secret_encrypted,  # secret-scan-ignore
        code=payload.code,
        allow_recovery=True,
        last_used_step=user.mfa_last_totp_step,
    )
    if not ok:
        await _audit_mfa_disable_failure(
            session, actor=actor, user=user, reason="invalid_mfa_code"
        )
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="Invalid MFA verification code.",
            error_type="urn:hostgrid:error:mfa_invalid_code",
        )
    clear_user_mfa_state(user)
    user.token_version += 1
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="auth.mfa_disabled",
        resource_type="user",
        resource_id=str(user.id),
        details={"token_version": user.token_version},
    )
    await session.commit()
    return _issue_session_response(user, settings)


def clear_user_mfa_state(user: User) -> None:
    """Wipe all stored MFA secret envelopes, step state, and recovery hashes on a user."""
    user.mfa_enabled = False
    user.mfa_secret_encrypted = None
    user.mfa_pending_secret_encrypted = None
    user.mfa_recovery_hashes_json = []
    user.mfa_last_totp_step = None


def _apply_step_up_consumption(
    user: User,
    step_used: int | None,
    recovery_used: str | None,
) -> None:
    if step_used is not None:
        user.mfa_last_totp_step = step_used
    if recovery_used is not None:
        user.mfa_recovery_hashes_json = [
            item for item in user.mfa_recovery_hashes_json if item != recovery_used
        ]


async def _audit_step_up_failure(
    session: AsyncSession,
    *,
    actor: ActorContext,
    action_name: str,
    resource_type: str,
    resource_id: str,
    reason: str,
) -> None:
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="auth.step_up_mfa_failed",
        resource_type=resource_type,
        resource_id=resource_id,
        details={"protected_action": action_name, "reason": reason},
    )
    await session.commit()


async def _load_mfa_user_for_step_up(
    session: AsyncSession,
    actor: ActorContext,
) -> User | None:
    if actor.actor_id is None:
        return None
    user = await _fetch_user_locked(session, actor.actor_id)
    if user is None or not user.mfa_enabled or not user.mfa_secret_encrypted:
        return None
    return user


async def require_step_up_mfa(
    session: AsyncSession,
    *,
    actor: ActorContext,
    settings: Settings,
    step_up_code: str | None,
    action_name: str,
    resource_type: str,
    resource_id: str,
) -> None:
    """Enforce fresh Step-Up TOTP/recovery code on critical mutations when actor uses MFA."""
    user = await _load_mfa_user_for_step_up(session, actor)
    if user is None or not user.mfa_secret_encrypted:
        return

    cleaned_code = (step_up_code or "").strip()
    if not cleaned_code:
        await _audit_step_up_failure(
            session,
            actor=actor,
            action_name=action_name,
            resource_type=resource_type,
            resource_id=resource_id,
            reason="missing_code",
        )
        raise DomainError(
            status_code=403,
            title="Step-Up MFA Required",
            detail=(
                "Sensitive operation requires a fresh MFA code in header "
                f"{STEP_UP_HEADER}."
            ),
            error_type="urn:hostgrid:error:step_up_mfa_required",
        )
    vault = VaultCryptoEnvelope.from_settings(settings)
    ok, step_used, recovery_used = _verify_factor_against_envelope(
        vault=vault,
        user=user,
        encrypted_secret=user.mfa_secret_encrypted,  # secret-scan-ignore
        code=cleaned_code,
        allow_recovery=True,
        last_used_step=user.mfa_last_totp_step,
    )
    if not ok:
        await _audit_step_up_failure(
            session,
            actor=actor,
            action_name=action_name,
            resource_type=resource_type,
            resource_id=resource_id,
            reason="invalid_code",
        )
        raise DomainError(
            status_code=403,
            title="Step-Up MFA Invalid",
            detail="Invalid or already-used Step-Up MFA verification code.",
            error_type="urn:hostgrid:error:step_up_mfa_invalid",
        )
    _apply_step_up_consumption(user, step_used, recovery_used)
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="auth.step_up_mfa_verified",
        resource_type=resource_type,
        resource_id=resource_id,
        details={
            "protected_action": action_name,
            "method": "recovery_code" if recovery_used else "totp",
        },
    )
