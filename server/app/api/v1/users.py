"""Admin-only user and role management endpoints (/api/v1/users, SPEC.md 1.2)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, status

from app.api.deps import AppSettings, DbSession, UserActor
from app.schemas.auth import (
    AdminResetPasswordRequest,
    UserCreateRequest,
    UserProfile,
    UserUpdateRequest,
)
from app.schemas.common import PaginatedResponse
from app.services.user_service import (
    create_user,
    list_users,
    reset_user_mfa,
    reset_user_password,
    update_user,
)

router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=PaginatedResponse[UserProfile])
async def get_users(
    actor: UserActor,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedResponse[UserProfile]:
    """List registered HostGrid users (admin only)."""
    return await list_users(session, actor=actor, limit=limit, offset=offset)


@router.post("", response_model=UserProfile, status_code=status.HTTP_201_CREATED)
async def register_user(
    payload: UserCreateRequest,
    actor: UserActor,
    session: DbSession,
) -> UserProfile:
    """Create a new HostGrid user with explicit RBAC role (admin only)."""
    return await create_user(session, actor=actor, payload=payload)


@router.patch("/{user_id}", response_model=UserProfile)
async def modify_user(
    user_id: UUID,
    payload: UserUpdateRequest,
    actor: UserActor,
    session: DbSession,
) -> UserProfile:
    """Update a user's RBAC role, active state, or unlock lockout (admin only)."""
    return await update_user(session, actor=actor, user_id=user_id, payload=payload)


@router.post("/{user_id}/reset-password", response_model=UserProfile)
async def admin_reset_password(
    user_id: UUID,
    payload: AdminResetPasswordRequest,
    actor: UserActor,
    session: DbSession,
    settings: AppSettings,
) -> UserProfile:
    """Reset a user's password, clear lockout, and invalidate existing sessions (admin only)."""
    return await reset_user_password(
        session,
        actor=actor,
        user_id=user_id,
        payload=payload,
        history_depth=settings.hostgrid_password_history_depth,
    )


@router.post("/{user_id}/reset-mfa", response_model=UserProfile)
async def admin_reset_mfa(
    user_id: UUID,
    actor: UserActor,
    session: DbSession,
) -> UserProfile:
    """Clear a user's MFA TOTP configuration and invalidate prior sessions (admin only)."""
    return await reset_user_mfa(session, actor=actor, user_id=user_id)
