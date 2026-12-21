# SPDX-License-Identifier: GPL-3.0-only
"""Operational observability, retention maintenance, and background job endpoints (/api/v1/ops)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request
from fastapi.responses import PlainTextResponse

from app.api.deps import AppSettings, DbSession, UserActor
from app.schemas.common import PaginatedResponse
from app.schemas.ops import BackgroundJobResponse, MaintenancePruneResponse
from app.services.jobs_service import get_background_job, list_background_jobs
from app.services.ops_service import prune_expired_auth_artifacts, render_authenticated_metrics

router = APIRouter(prefix="/ops", tags=["ops"])


@router.get("/metrics", response_class=PlainTextResponse)
async def get_ops_metrics(
    request: Request,
    actor: UserActor,
    session: DbSession,
) -> PlainTextResponse:
    """Return Prometheus 0.0.4 metrics for authenticated console users."""
    body = await render_authenticated_metrics(
        session,
        actor=actor,
        registry=request.app.state.metrics,
    )
    return PlainTextResponse(
        content=body,
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@router.post("/maintenance/prune", response_model=MaintenancePruneResponse)
async def prune_auth_maintenance(
    actor: UserActor,
    session: DbSession,
    settings: AppSettings,
    dry_run: Annotated[bool, Query()] = False,
) -> MaintenancePruneResponse:
    """Purge expired auth, snapshot, alert delivery, and idempotency artifacts (admin only)."""
    return await prune_expired_auth_artifacts(
        session,
        actor=actor,
        settings=settings,
        dry_run=dry_run,
    )


@router.get("/jobs", response_model=PaginatedResponse[BackgroundJobResponse])
async def get_ops_jobs(
    actor: UserActor,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedResponse[BackgroundJobResponse]:
    """List recent asynchronous background jobs (operator/admin)."""
    return await list_background_jobs(session, actor=actor, limit=limit, offset=offset)


@router.get("/jobs/{job_id}", response_model=BackgroundJobResponse)
async def get_ops_job_detail(
    job_id: UUID,
    actor: UserActor,
    session: DbSession,
) -> BackgroundJobResponse:
    """Fetch status and progress of an asynchronous background job (operator/admin)."""
    return await get_background_job(session, actor=actor, job_id=job_id)
