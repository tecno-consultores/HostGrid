"""Enrollment endpoints (/api/v1/enrollments)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Response, status

from app.api.deps import AppSettings, DbSession, UserActor
from app.schemas.common import PaginatedResponse
from app.schemas.enrollment import (
    EnrollmentRegisterRequest,
    EnrollmentRegisterResponse,
    EnrollmentTokenCreateRequest,
    EnrollmentTokenListItem,
    EnrollmentTokenResponse,
)
from app.services.enrollment_service import (
    create_enrollment_token,
    delete_enrollment_token,
    list_enrollment_tokens,
    register_agent,
)

router = APIRouter(prefix="/enrollments", tags=["enrollments"])


@router.get("/tokens", response_model=PaginatedResponse[EnrollmentTokenListItem])
async def get_tokens(
    actor: UserActor,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedResponse[EnrollmentTokenListItem]:
    """List issued enrollment tokens without exposing secrets (operator/admin)."""
    return await list_enrollment_tokens(session, actor=actor, limit=limit, offset=offset)


@router.post(
    "/tokens",
    response_model=EnrollmentTokenResponse,
    status_code=status.HTTP_201_CREATED,
)
async def issue_token(
    payload: EnrollmentTokenCreateRequest,
    actor: UserActor,
    session: DbSession,
) -> EnrollmentTokenResponse:
    """Issue a single-use expiring enrollment token."""
    return await create_enrollment_token(session, actor=actor, payload=payload)


@router.delete("/tokens/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_token(
    token_id: UUID,
    actor: UserActor,
    session: DbSession,
) -> Response:
    """Revoke an enrollment token immediately (operator/admin)."""
    await delete_enrollment_token(session, actor=actor, token_id=token_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/register",
    response_model=EnrollmentRegisterResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register(
    payload: EnrollmentRegisterRequest,
    session: DbSession,
    settings: AppSettings,
) -> EnrollmentRegisterResponse:
    """Enroll a hostgrid-agent node using a single-use token."""
    return await register_agent(session, settings=settings, payload=payload)
