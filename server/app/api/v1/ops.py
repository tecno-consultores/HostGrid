"""Operational observability and maintenance endpoints (/api/v1/ops)."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

from app.api.deps import DbSession, UserActor
from app.schemas.ops import MaintenancePruneResponse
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
) -> MaintenancePruneResponse:
    """Purge expired revoked JWTs and stale MFA challenges (admin only)."""
    return await prune_expired_auth_artifacts(session, actor=actor)
