"""Authentication, lockout enforcement, and bootstrap admin provisioning."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Literal, cast
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import DomainError
from app.core.rbac import ActorContext, Role
from app.core.security import (
    create_access_token,
    decode_access_token,
    format_rfc3339,
    hash_password,
    utc_now,
    verify_password,
    verify_password_constant_time,
)
from app.db.models import RevokedToken, User
from app.schemas.auth import (
    ChangePasswordRequest,
    LogoutResponse,
    MfaChallengeResponse,
    TokenResponse,
    UserProfile,
)
from app.services.mfa_service import issue_mfa_challenge
from app.services.worm import append_audit_log

MAX_FAILED_ATTEMPTS = 3
LOCKOUT_MINUTES = 15
DEFAULT_PASSWORD_HISTORY_DEPTH = 5


async def _load_user_for_login(session: AsyncSession, username: str) -> User | None:
    stmt = select(User).where(User.username == username)
    if session.get_bind().dialect.name == "postgresql":
        stmt = stmt.with_for_update(key_share=True)
    return (await session.execute(stmt)).scalar_one_or_none()


async def _ensure_token_active(
    session: AsyncSession,
    claims: dict[str, Any],
    user: User,
) -> None:
    raw_tv = claims.get("tv")
    if raw_tv is not None and int(raw_tv) != user.token_version:
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="Authentication session has been revoked.",
            error_type="urn:hostgrid:error:auth",
        )
    jti = str(claims.get("jti", ""))
    if not jti:
        return
    revoked = (
        await session.execute(select(RevokedToken.jti).where(RevokedToken.jti == jti))
    ).scalar_one_or_none()
    if revoked is not None:
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="Authentication session has been revoked.",
            error_type="urn:hostgrid:error:auth",
        )


def _ensure_session_within_max_lifetime(
    claims: dict[str, Any],
    settings: Settings,
) -> int:
    now_ts = int(utc_now().timestamp())
    session_started_at = int(claims.get("sat", claims.get("iat", now_ts)))
    max_lifetime_sec = settings.hostgrid_session_max_lifetime_minutes * 60
    if now_ts - session_started_at >= max_lifetime_sec:
        raise DomainError(
            status_code=401,
            title="Session Expired",
            detail="Absolute session lifetime reached; re-authentication required.",
            error_type="urn:hostgrid:error:auth",
        )
    return session_started_at


async def resolve_user_from_jwt(
    token: str,
    session: AsyncSession,
    settings: Settings,
) -> tuple[User, ActorContext]:
    """Validate JWT signature/version/revocation and resolve active human actor context."""
    claims = decode_access_token(token, settings.hostgrid_jwt_secret)
    _ensure_session_within_max_lifetime(claims, settings)
    try:
        user_id = UUID(str(claims["sub"]))
    except (KeyError, ValueError) as exc:
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="Malformed authentication subject.",
            error_type="urn:hostgrid:error:auth",
        ) from exc

    user = (await session.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None or not user.is_active:
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="User account is inactive or does not exist.",
            error_type="urn:hostgrid:error:auth",
        )
    await _ensure_token_active(session, claims, user)
    actor = ActorContext(
        actor_id=user.id,
        username=user.username,
        role=Role(user.role),
        is_agent=False,
    )
    return user, actor


def to_user_profile(user: User) -> UserProfile:
    """Serialize ORM User to UserProfile schema."""
    return UserProfile(
        id=user.id,
        username=user.username,
        email=user.email,
        role=cast(Literal["admin", "approver", "operator", "viewer"], user.role),
        is_active=user.is_active,
        mfa_enabled=user.mfa_enabled,
    )


def _is_locked(user: User) -> bool:
    if user.locked_until is None:
        return False
    locked_utc = (
        user.locked_until.astimezone(UTC)
        if user.locked_until.tzinfo is not None
        else user.locked_until.replace(tzinfo=UTC)
    )
    return locked_utc > utc_now()


def push_password_history(
    existing: list[str] | None,
    current_hash: str,
    new_hash: str,
    *,
    depth: int = DEFAULT_PASSWORD_HISTORY_DEPTH,
) -> list[str]:
    """Append a password hash while retaining at most `depth` recent hashes."""
    history = [item for item in (existing or []) if item]
    if current_hash and current_hash not in history:
        history.append(current_hash)
    history.append(new_hash)
    return history[-max(1, depth) :]


def _ensure_password_not_reused(user: User, new_password: str, *, depth: int) -> None:
    window = max(1, depth)
    recent = list(dict.fromkeys([*user.password_history_json[-window:], user.password_hash]))
    for prev_hash in recent:
        if prev_hash and verify_password(new_password, prev_hash):
            raise DomainError(
                status_code=422,
                title="Invalid Password",
                detail=f"New password cannot reuse any of the last {window} passwords.",
                error_type="urn:hostgrid:error:password_reuse",
            )


async def _record_failed_attempt(
    session: AsyncSession,
    user: User,
    *,
    max_attempts: int,
    lockout_minutes: int,
) -> None:
    if user.locked_until is not None:
        user.failed_attempts = 0
        user.locked_until = None
    user.failed_attempts += 1
    should_lock = user.failed_attempts >= max_attempts
    if should_lock:
        user.locked_until = utc_now() + timedelta(minutes=lockout_minutes)
    await append_audit_log(
        session,
        actor_id=user.id,
        actor_username=user.username,
        action="auth.login_failed",
        resource_type="user",
        resource_id=str(user.id),
        details={"failed_attempts": user.failed_attempts, "max_attempts": max_attempts},
    )
    if should_lock:
        await append_audit_log(
            session,
            actor_id=user.id,
            actor_username=user.username,
            action="auth.account_locked",
            resource_type="user",
            resource_id=str(user.id),
            details={"lockout_minutes": lockout_minutes, "failed_attempts": user.failed_attempts},
        )
    await session.commit()


async def _audit_rejected_login(
    session: AsyncSession,
    *,
    username: str,
    user: User | None,
    reason: str,
) -> None:
    await append_audit_log(
        session,
        actor_id=user.id if user is not None else None,
        actor_username=username,
        action="auth.login_failed",
        resource_type="user",
        resource_id=str(user.id) if user is not None else username,
        details={"reason": reason},
    )
    await session.commit()


async def authenticate_user(
    session: AsyncSession,
    *,
    settings: Settings,
    username: str,
    password: str,
) -> TokenResponse | MfaChallengeResponse:
    """Authenticate human user via constant-time Argon2id and return JWT or MFA challenge."""
    user = await _load_user_for_login(session, username)
    if user is None or not user.is_active:
        verify_password_constant_time(password, None)
        await _audit_rejected_login(
            session, username=username, user=user, reason="inactive_or_unknown"
        )
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="Invalid username or password.",
            error_type="urn:hostgrid:error:auth",
        )
    if _is_locked(user):
        await _audit_rejected_login(session, username=username, user=user, reason="account_locked")
        raise DomainError(
            status_code=423,
            title="Account Locked",
            detail="Account is temporarily locked due to repeated failed logins.",
            error_type="urn:hostgrid:error:account_locked",
        )
    if not verify_password_constant_time(password, user.password_hash):
        await _record_failed_attempt(
            session,
            user,
            max_attempts=settings.hostgrid_max_failed_logins,
            lockout_minutes=settings.hostgrid_lockout_minutes,
        )
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="Invalid username or password.",
            error_type="urn:hostgrid:error:auth",
        )

    user.failed_attempts = 0
    user.locked_until = None
    if user.mfa_enabled and user.mfa_secret_encrypted:
        return await issue_mfa_challenge(session, user=user)

    token, expires_at = create_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        secret=settings.hostgrid_jwt_secret,  # secret-scan-ignore
        expire_minutes=settings.hostgrid_jwt_expire_minutes,
        token_version=user.token_version,
    )
    await append_audit_log(
        session,
        actor_id=user.id,
        actor_username=user.username,
        action="auth.login_success",
        resource_type="user",
        resource_id=str(user.id),
        details={"role": user.role},
    )
    await session.commit()
    return TokenResponse(
        access_token=token,
        expires_at=format_rfc3339(expires_at),
        user=to_user_profile(user),
    )


async def ensure_bootstrap_admin(session: AsyncSession, settings: Settings) -> bool:
    """Create initial admin strictly from environment variables if configured and absent."""
    username = settings.hostgrid_bootstrap_admin_username.strip()
    password = settings.hostgrid_bootstrap_admin_password  # secret-scan-ignore
    email = settings.hostgrid_bootstrap_admin_email.strip().lower()
    if not username or not password or not email:
        return False

    existing = (
        await session.execute(
            select(User).where(or_(User.username == username, User.email == email))
        )
    ).scalar_one_or_none()
    if existing is not None:
        return False

    pw_hash = hash_password(password)
    admin = User(
        username=username,
        email=email,
        password_hash=pw_hash,
        password_history_json=[pw_hash],
        role="admin",
        is_active=True,
    )
    session.add(admin)
    await session.flush()
    await append_audit_log(
        session,
        actor_id=admin.id,
        actor_username=admin.username,
        action="user.bootstrap_admin_created",
        resource_type="user",
        resource_id=str(admin.id),
        details={"role": "admin"},
    )
    await session.commit()
    return True


async def _try_insert_revoked_jti(
    session: AsyncSession,
    *,
    jti: str,
    user_id: UUID,
    expires_at: datetime,
    revoked_at: datetime,
    reason: str,
) -> bool:
    try:
        async with session.begin_nested():
            session.add(
                RevokedToken(
                    jti=jti,
                    user_id=user_id,
                    expires_at=expires_at,
                    revoked_at=revoked_at,
                    reason=reason,
                )
            )
            await session.flush()
    except IntegrityError:
        return False
    return True


async def _revoke_token_jti(
    session: AsyncSession,
    *,
    settings: Settings,
    user_id: UUID,
    raw_token: str,
    reason: str,
) -> tuple[str, datetime, bool]:
    claims = decode_access_token(raw_token, settings.hostgrid_jwt_secret)
    jti = str(claims.get("jti", ""))
    exp_ts = int(claims.get("exp", int(utc_now().timestamp())))
    exp_dt = datetime.fromtimestamp(exp_ts, tz=UTC)
    now = utc_now()
    if not jti:
        return jti, now, True
    newly_revoked = await _try_insert_revoked_jti(
        session,
        jti=jti,
        user_id=user_id,
        expires_at=exp_dt,
        revoked_at=now,
        reason=reason,
    )
    return jti, now, newly_revoked


async def logout_user(
    session: AsyncSession,
    *,
    settings: Settings,
    user: User,
    actor: ActorContext,
    raw_token: str,
) -> LogoutResponse:
    """Revoke current JWT JTI in persistent store and record WORM logout event."""
    jti, now, newly_revoked = await _revoke_token_jti(
        session,
        settings=settings,
        user_id=user.id,
        raw_token=raw_token,
        reason="logout",
    )
    if newly_revoked:
        await append_audit_log(
            session,
            actor_id=actor.actor_id,
            actor_username=actor.username,
            action="auth.logout",
            resource_type="user",
            resource_id=str(user.id),
            details={"jti": jti},
        )
        await session.commit()
    return LogoutResponse(revoked_at=format_rfc3339(now))


async def refresh_user_session(
    session: AsyncSession,
    *,
    settings: Settings,
    user: User,
    actor: ActorContext,
    raw_token: str,
) -> TokenResponse:
    """Rotate active JWT with sliding TTL, enforcing absolute session max lifetime."""
    claims = decode_access_token(raw_token, settings.hostgrid_jwt_secret)
    session_started_at = _ensure_session_within_max_lifetime(claims, settings)
    max_exp_ts = session_started_at + (settings.hostgrid_session_max_lifetime_minutes * 60)
    previous_jti, _, newly_revoked = await _revoke_token_jti(
        session,
        settings=settings,
        user_id=user.id,
        raw_token=raw_token,
        reason="refresh",
    )
    if not newly_revoked:
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="Authentication session has been revoked.",
            error_type="urn:hostgrid:error:auth",
        )
    token, expires_at = create_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        secret=settings.hostgrid_jwt_secret,  # secret-scan-ignore
        expire_minutes=settings.hostgrid_jwt_expire_minutes,
        token_version=user.token_version,
        session_started_at=session_started_at,
        max_exp_ts=max_exp_ts,
    )
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="auth.token_refreshed",
        resource_type="user",
        resource_id=str(user.id),
        details={"previous_jti": previous_jti},
    )
    await session.commit()
    return TokenResponse(
        access_token=token,
        expires_at=format_rfc3339(expires_at),
        user=to_user_profile(user),
    )


async def change_own_password(
    session: AsyncSession,
    *,
    settings: Settings,
    user: User,
    actor: ActorContext,
    payload: ChangePasswordRequest,
) -> TokenResponse:
    """Rotate authenticated user's password, enforce history, revoke prior JWTs, and re-issue."""
    if not verify_password(payload.current_password, user.password_hash):
        await append_audit_log(
            session,
            actor_id=actor.actor_id,
            actor_username=actor.username,
            action="auth.password_change_failed",
            resource_type="user",
            resource_id=str(user.id),
            details={"reason": "invalid_current_password"},
        )
        await session.commit()
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="Current password is incorrect.",
            error_type="urn:hostgrid:error:auth",
        )
    depth = settings.hostgrid_password_history_depth
    _ensure_password_not_reused(user, payload.new_password, depth=depth)
    previous_hash = user.password_hash
    new_hash = hash_password(payload.new_password)
    user.password_hash = new_hash
    user.password_history_json = push_password_history(
        user.password_history_json,
        previous_hash,
        new_hash,
        depth=depth,
    )
    user.token_version += 1
    token, expires_at = create_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        secret=settings.hostgrid_jwt_secret,  # secret-scan-ignore
        expire_minutes=settings.hostgrid_jwt_expire_minutes,
        token_version=user.token_version,
    )
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="auth.password_changed",
        resource_type="user",
        resource_id=str(user.id),
        details={"token_version": user.token_version},
    )
    await session.commit()
    return TokenResponse(
        access_token=token,
        expires_at=format_rfc3339(expires_at),
        user=to_user_profile(user),
    )
