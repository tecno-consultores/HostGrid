"""Governed patching plan endpoints (/api/v1/patching, Phase 3)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request, status

from app.api.deps import AppSettings, DbSession, UserActor
from app.schemas.common import PaginatedResponse, sanitize_query_optional
from app.schemas.patching import (
    PatchDecisionRequest,
    PatchDryRunSubmitRequest,
    PatchPlanCancelRequest,
    PatchPlanCreateRequest,
    PatchPlanResponse,
    WaveHealthReportRequest,
)
from app.services.patching.service import (
    cancel_patch_plan,
    create_patch_plan,
    decide_patch_plan,
    get_patch_plan,
    list_patch_plans,
    report_wave_health,
    start_canary_execution,
    submit_dry_run,
)

router = APIRouter(prefix="/patching", tags=["patching"])


@router.get("/plans", response_model=PaginatedResponse[PatchPlanResponse])
async def get_patch_plans(
    actor: UserActor,
    session: DbSession,
    status_filter: Annotated[str | None, Query(alias="status", max_length=32)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedResponse[PatchPlanResponse]:
    """List governed patch plans with optional status filtering."""
    return await list_patch_plans(
        session,
        actor=actor,
        status_filter=sanitize_query_optional(status_filter),
        limit=limit,
        offset=offset,
    )


@router.get("/plans/{plan_id}", response_model=PatchPlanResponse)
async def fetch_patch_plan(
    plan_id: UUID,
    actor: UserActor,
    session: DbSession,
) -> PatchPlanResponse:
    """Get governed patch plan details, canary waves, dry-run report, and Maker-Checker trail."""
    return await get_patch_plan(session, actor=actor, plan_id=plan_id)


@router.post("/plans", response_model=PatchPlanResponse, status_code=status.HTTP_201_CREATED)
async def new_patch_plan(
    payload: PatchPlanCreateRequest,
    actor: UserActor,
    session: DbSession,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key", max_length=64)] = None,
) -> PatchPlanResponse:
    """Create a governed patch plan and execute repository pre-verification (operator/admin)."""
    return await create_patch_plan(
        session,
        actor=actor,
        payload=payload,
        idempotency_key=idempotency_key,
    )


@router.post("/plans/{plan_id}/dry-run", response_model=PatchPlanResponse)
async def record_dry_run(
    plan_id: UUID,
    payload: PatchDryRunSubmitRequest,
    request: Request,
    actor: UserActor,
    session: DbSession,
) -> PatchPlanResponse:
    """Submit per-host dry-run outcomes to transition DRY_RUN_READY -> PENDING_APPROVAL."""
    return await submit_dry_run(
        session,
        actor=actor,
        plan_id=plan_id,
        payload=payload,
        settings=request.app.state.settings,
        transport=getattr(request.app.state, "webhook_transport", None),
        metrics=getattr(request.app.state, "metrics", None),
    )


@router.post("/plans/{plan_id}/decision", response_model=PatchPlanResponse)
async def plan_decision(
    plan_id: UUID,
    payload: PatchDecisionRequest,
    actor: UserActor,
    session: DbSession,
    settings: AppSettings,
    step_up_code: Annotated[
        str | None, Header(alias="X-HostGrid-StepUp-Code", max_length=32)
    ] = None,
) -> PatchPlanResponse:
    """Approve or reject a patch plan enforcing Maker-Checker and Step-Up MFA."""
    return await decide_patch_plan(
        session,
        actor=actor,
        plan_id=plan_id,
        payload=payload,
        settings=settings,
        step_up_code=step_up_code,
    )


@router.post("/plans/{plan_id}/cancel", response_model=PatchPlanResponse)
async def cancel_plan(
    plan_id: UUID,
    payload: PatchPlanCancelRequest,
    actor: UserActor,
    session: DbSession,
) -> PatchPlanResponse:
    """Cancel a non-running patch plan with WORM audit rationale (operator/admin)."""
    return await cancel_patch_plan(
        session,
        actor=actor,
        plan_id=plan_id,
        payload=payload,
    )


@router.post("/plans/{plan_id}/execute", response_model=PatchPlanResponse)
async def execute_canary(
    plan_id: UUID,
    actor: UserActor,
    session: DbSession,
    settings: AppSettings,
    step_up_code: Annotated[
        str | None, Header(alias="X-HostGrid-StepUp-Code", max_length=32)
    ] = None,
) -> PatchPlanResponse:
    """Start progressive canary rollout (APPROVED -> CANARY_WAVE) with Step-Up MFA."""
    return await start_canary_execution(
        session,
        actor=actor,
        plan_id=plan_id,
        settings=settings,
        step_up_code=step_up_code,
    )


@router.post("/plans/{plan_id}/wave-report", response_model=PatchPlanResponse)
async def wave_report(
    plan_id: UUID,
    payload: WaveHealthReportRequest,
    request: Request,
    actor: UserActor,
    session: DbSession,
) -> PatchPlanResponse:
    """Record wave health telemetry to advance waves or trigger Safe Mode rollback."""
    return await report_wave_health(
        session,
        actor=actor,
        plan_id=plan_id,
        payload=payload,
        settings=request.app.state.settings,
        transport=getattr(request.app.state, "webhook_transport", None),
        metrics=getattr(request.app.state, "metrics", None),
    )
