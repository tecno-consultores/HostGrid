"""Authentication and MFA TOTP endpoints (/api/v1/auth)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Header

from app.api.deps import AppSettings, BearerTokenStr, CurrentUserPair, DbSession
from app.schemas.auth import (
    ChangePasswordRequest,
    LoginRequest,
    LogoutResponse,
    MfaChallengeResponse,
    MfaCodeRequest,
    MfaConfirmResponse,
    MfaDisableRequest,
    MfaEnrollResponse,
    MfaVerifyRequest,
    TokenResponse,
    UserProfile,
)
from app.services.auth_service import (
    authenticate_user,
    change_own_password,
    logout_user,
    refresh_user_session,
    to_user_profile,
)
from app.services.mfa_service import (
    STEP_UP_HEADER,
    confirm_mfa_enrollment,
    disable_own_mfa,
    regenerate_recovery_codes,
    start_mfa_enrollment,
    verify_mfa_challenge,
)

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse | MfaChallengeResponse)
async def login(
    payload: LoginRequest,
    session: DbSession,
    settings: AppSettings,
) -> TokenResponse | MfaChallengeResponse:
    """Authenticate user credentials and return JWT or pre-auth MFA challenge."""
    return await authenticate_user(
        session,
        settings=settings,
        username=payload.username,
        password=payload.password,  # secret-scan-ignore
    )


@router.post("/mfa/verify", response_model=TokenResponse)
async def mfa_verify(
    payload: MfaVerifyRequest,
    session: DbSession,
    settings: AppSettings,
) -> TokenResponse:
    """Verify pre-auth MFA TOTP/recovery code and complete session login."""
    return await verify_mfa_challenge(session, settings=settings, payload=payload)


@router.post("/mfa/enroll", response_model=MfaEnrollResponse)
async def mfa_enroll(
    user_and_actor: CurrentUserPair,
    session: DbSession,
    settings: AppSettings,
    step_up_code: Annotated[str | None, Header(alias=STEP_UP_HEADER)] = None,
) -> MfaEnrollResponse:
    """Initialize encrypted TOTP secret enrollment for authenticated user."""
    return await start_mfa_enrollment(
        session,
        settings=settings,
        user=user_and_actor[0],
        actor=user_and_actor[1],
        step_up_code=step_up_code,
    )


@router.post("/mfa/recovery-codes/regenerate", response_model=MfaConfirmResponse)
async def mfa_regenerate_recovery_codes(
    user_and_actor: CurrentUserPair,
    session: DbSession,
    settings: AppSettings,
    step_up_code: Annotated[str | None, Header(alias=STEP_UP_HEADER)] = None,
) -> MfaConfirmResponse:
    """Regenerate single-use MFA recovery codes with Step-Up verification."""
    return await regenerate_recovery_codes(
        session,
        settings=settings,
        user=user_and_actor[0],
        actor=user_and_actor[1],
        step_up_code=step_up_code,
    )


@router.post("/mfa/confirm", response_model=MfaConfirmResponse)
async def mfa_confirm(
    payload: MfaCodeRequest,
    user_and_actor: CurrentUserPair,
    session: DbSession,
    settings: AppSettings,
) -> MfaConfirmResponse:
    """Confirm TOTP code, activate MFA, and emit one-time recovery codes."""
    return await confirm_mfa_enrollment(
        session,
        settings=settings,
        user=user_and_actor[0],
        actor=user_and_actor[1],
        payload=payload,
    )


@router.post("/mfa/disable", response_model=TokenResponse)
async def mfa_disable(
    payload: MfaDisableRequest,
    user_and_actor: CurrentUserPair,
    session: DbSession,
    settings: AppSettings,
) -> TokenResponse:
    """Step-up disable own MFA TOTP requiring password and valid code."""
    return await disable_own_mfa(
        session,
        settings=settings,
        user=user_and_actor[0],
        actor=user_and_actor[1],
        payload=payload,
    )


@router.get("/me", response_model=UserProfile)
async def me(user_and_actor: CurrentUserPair) -> UserProfile:
    """Return profile and role of current authenticated user."""
    return to_user_profile(user_and_actor[0])


@router.post("/refresh", response_model=TokenResponse)
async def refresh(
    user_and_actor: CurrentUserPair,
    raw_token: BearerTokenStr,
    session: DbSession,
    settings: AppSettings,
) -> TokenResponse:
    """Rotate active JWT session with sliding TTL and revoke the previous JTI."""
    return await refresh_user_session(
        session,
        settings=settings,
        user=user_and_actor[0],
        actor=user_and_actor[1],
        raw_token=raw_token,
    )


@router.post("/logout", response_model=LogoutResponse)
async def logout(
    user_and_actor: CurrentUserPair,
    raw_token: BearerTokenStr,
    session: DbSession,
    settings: AppSettings,
) -> LogoutResponse:
    """Revoke current JWT session server-side."""
    return await logout_user(
        session,
        settings=settings,
        user=user_and_actor[0],
        actor=user_and_actor[1],
        raw_token=raw_token,
    )


@router.post("/change-password", response_model=TokenResponse)
async def change_password(
    payload: ChangePasswordRequest,
    user_and_actor: CurrentUserPair,
    session: DbSession,
    settings: AppSettings,
) -> TokenResponse:
    """Rotate authenticated user's password and invalidate prior JWT sessions."""
    return await change_own_password(
        session,
        settings=settings,
        user=user_and_actor[0],
        actor=user_and_actor[1],
        payload=payload,
    )
