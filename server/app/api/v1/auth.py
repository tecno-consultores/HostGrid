"""Authentication endpoints (/api/v1/auth)."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import AppSettings, BearerTokenStr, CurrentUserPair, DbSession
from app.schemas.auth import (
    ChangePasswordRequest,
    LoginRequest,
    LogoutResponse,
    TokenResponse,
    UserProfile,
)
from app.services.auth_service import (
    authenticate_user,
    change_own_password,
    logout_user,
    to_user_profile,
)

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
async def login(
    payload: LoginRequest,
    session: DbSession,
    settings: AppSettings,
) -> TokenResponse:
    """Authenticate user credentials and return JWT access token."""
    return await authenticate_user(
        session,
        settings=settings,
        username=payload.username,
        password=payload.password,
    )


@router.get("/me", response_model=UserProfile)
async def me(user_and_actor: CurrentUserPair) -> UserProfile:
    """Return profile and role of current authenticated user."""
    return to_user_profile(user_and_actor[0])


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
