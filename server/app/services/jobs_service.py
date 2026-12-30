# SPDX-License-Identifier: GPL-3.0-only
"""PostgreSQL-backed asynchronous background job queue (FOR UPDATE SKIP LOCKED)."""

from __future__ import annotations

import asyncio
import logging
import os
import socket
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

import httpx
from sqlalchemy import and_, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.errors import DomainError
from app.core.observability import MetricsRegistry
from app.core.rbac import ADMIN_ONLY, OPERATOR_OR_ADMIN, ActorContext, require_roles
from app.core.security import format_rfc3339, utc_now
from app.db.base import AUDIT_HMAC_SESSION_KEY
from app.db.models import BackgroundJob
from app.schemas.common import PaginatedResponse
from app.schemas.ops import BackgroundJobResponse
from app.services.alerts_service import process_due_webhook_outbox
from app.services.cve.matcher import rescan_fleet_cves_batched
from app.services.ops_service import run_retention_prune_internal

JOB_TYPE_CVE_RESCAN_FLEET = "cve.rescan_fleet"
JOB_TYPE_RETENTION_PRUNE = "ops.retention_prune"
_JOB_RETRY_BASE_SEC = 30
_JOB_LEASE_SECONDS = 900
_WORKER_LOGGER = logging.getLogger("hostgrid.worker")


def _build_worker_id(mode: str) -> str:
    return f"{socket.gethostname()[:48]}-{os.getpid()}-{mode}"


def serialize_background_job(job: BackgroundJob) -> BackgroundJobResponse:
    """Convert ORM BackgroundJob into API response DTO."""
    return BackgroundJobResponse(
        id=job.id,
        job_type=job.job_type,
        status=job.status,
        progress_current=job.progress_current,
        progress_total=job.progress_total,
        attempts=job.attempts,
        max_attempts=job.max_attempts,
        result=job.result_json,
        error_detail=job.error_detail,
        created_at=format_rfc3339(job.created_at),
        updated_at=format_rfc3339(job.updated_at),
        finished_at=format_rfc3339(job.finished_at) if job.finished_at else None,
    )


async def enqueue_background_job(
    session: AsyncSession,
    *,
    job_type: str,
    payload: dict[str, Any] | None = None,
    actor_id: UUID | None = None,
    max_attempts: int = 3,
    run_after_seconds: int = 0,
) -> BackgroundJobResponse:
    """Persist a new asynchronous background job in PostgreSQL."""
    now = utc_now()
    job = BackgroundJob(
        job_type=job_type,
        status="pending",
        payload_json=payload or {},
        progress_current=0,
        progress_total=0,
        attempts=0,
        max_attempts=max(1, max_attempts),
        run_after=now + timedelta(seconds=max(0, run_after_seconds)),
        created_by=actor_id,
    )
    session.add(job)
    await session.commit()
    await session.refresh(job)
    return serialize_background_job(job)


async def enqueue_cve_rescan_job(
    session: AsyncSession,
    *,
    actor: ActorContext,
) -> BackgroundJobResponse:
    """Enqueue an asynchronous batched fleet CVE rescan job (admin only)."""
    require_roles(actor, ADMIN_ONLY)
    return await enqueue_background_job(
        session,
        job_type=JOB_TYPE_CVE_RESCAN_FLEET,
        payload={"actor_username": actor.username},
        actor_id=actor.actor_id,
        max_attempts=3,
    )


async def list_background_jobs(
    session: AsyncSession,
    *,
    actor: ActorContext,
    limit: int = 25,
    offset: int = 0,
) -> PaginatedResponse[BackgroundJobResponse]:
    """List recent asynchronous background jobs (operator/admin)."""
    require_roles(actor, OPERATOR_OR_ADMIN)
    total = int((await session.execute(select(func.count(BackgroundJob.id)))).scalar_one())
    rows = (
        await session.execute(
            select(BackgroundJob)
            .order_by(desc(BackgroundJob.created_at))
            .limit(limit)
            .offset(offset)
        )
    ).scalars().all()
    return PaginatedResponse(
        items=[serialize_background_job(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


async def get_background_job(
    session: AsyncSession,
    *,
    actor: ActorContext,
    job_id: UUID,
) -> BackgroundJobResponse:
    """Fetch status and progress of a single asynchronous job (operator/admin)."""
    require_roles(actor, OPERATOR_OR_ADMIN)
    row = (
        await session.execute(select(BackgroundJob).where(BackgroundJob.id == job_id))
    ).scalar_one_or_none()
    if row is None:
        raise DomainError(
            status_code=404,
            title="Not Found",
            detail="Background job not found.",
            error_type="urn:hostgrid:error:not_found",
        )
    return serialize_background_job(row)


async def ensure_scheduled_retention_job(
    session: AsyncSession,
    *,
    interval_minutes: int,
) -> bool:
    """Schedule the next periodic retention prune job if none is queued or running."""
    existing = (
        await session.execute(
            select(BackgroundJob.id)
            .where(
                BackgroundJob.job_type == JOB_TYPE_RETENTION_PRUNE,
                BackgroundJob.status.in_(("pending", "running")),
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if existing is not None:
        return False
    await enqueue_background_job(
        session,
        job_type=JOB_TYPE_RETENTION_PRUNE,
        payload={"actor_username": "system-worker"},
        actor_id=None,
        max_attempts=2,
        run_after_seconds=max(60, interval_minutes * 60),
    )
    return True


async def _select_claimable_job(
    session: AsyncSession,
    *,
    now: datetime,
) -> BackgroundJob | None:
    stale_cutoff = now - timedelta(seconds=_JOB_LEASE_SECONDS)
    due_pending = and_(BackgroundJob.status == "pending", BackgroundJob.run_after <= now)
    stale_running = and_(
        BackgroundJob.status == "running",
        BackgroundJob.locked_at.is_not(None),
        BackgroundJob.locked_at <= stale_cutoff,
    )
    stmt = (
        select(BackgroundJob)
        .where(or_(due_pending, stale_running))
        .order_by(BackgroundJob.run_after.asc(), BackgroundJob.created_at.asc())
        .limit(1)
    )
    if session.get_bind().dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    return (await session.execute(stmt)).scalar_one_or_none()


async def _claim_next_job(
    session: AsyncSession,
    *,
    worker_id: str,
) -> BackgroundJob | None:
    while True:
        now = utc_now()
        job = await _select_claimable_job(session, now=now)
        if job is None:
            return None
        if job.status == "running" and job.attempts >= job.max_attempts:
            job.status = "failed"
            job.error_detail = "Worker lease expired"
            job.finished_at = now
            job.updated_at = now
            job.locked_by = None
            job.locked_at = None
            await session.commit()
            continue
        job.status = "running"
        job.attempts += 1
        job.locked_by = worker_id
        job.locked_at = now
        job.updated_at = now
        await session.commit()
        return job


async def _execute_job_handler(
    session: AsyncSession,
    job: BackgroundJob,
    *,
    settings: Settings,
) -> dict[str, Any]:
    actor_username = str(job.payload_json.get("actor_username") or "system-worker")
    if job.job_type == JOB_TYPE_CVE_RESCAN_FLEET:
        async def _update_progress(done: int, total: int) -> None:
            now = utc_now()
            job.progress_current = done
            job.progress_total = total
            job.updated_at = now
            job.locked_at = now

        res = await rescan_fleet_cves_batched(
            session,
            actor_id=job.created_by,
            actor_username=actor_username,
            commit_per_batch=True,
            on_progress=_update_progress,
        )
        return res.model_dump()

    if job.job_type == JOB_TYPE_RETENTION_PRUNE:
        prune_res = await run_retention_prune_internal(
            session,
            actor_id=job.created_by,
            actor_username=actor_username,
            settings=settings,
            dry_run=False,
        )
        return prune_res.model_dump()

    raise ValueError(f"Unsupported background job_type: {job.job_type}")


async def _mark_job_failed(session: AsyncSession, job: BackgroundJob, exc: Exception) -> None:
    await session.rollback()
    refreshed = (
        await session.execute(select(BackgroundJob).where(BackgroundJob.id == job.id))
    ).scalar_one_or_none()
    if refreshed is None:
        return
    now = utc_now()
    refreshed.error_detail = str(exc)[:500]
    refreshed.updated_at = now
    refreshed.locked_by = None
    refreshed.locked_at = None
    if refreshed.attempts >= refreshed.max_attempts:
        refreshed.status = "failed"
        refreshed.finished_at = now
    else:
        refreshed.status = "pending"
        refreshed.run_after = now + timedelta(seconds=_JOB_RETRY_BASE_SEC * refreshed.attempts)
    await session.commit()


async def _release_cancelled_job(session: AsyncSession, job: BackgroundJob) -> None:
    await session.rollback()
    refreshed = (
        await session.execute(select(BackgroundJob).where(BackgroundJob.id == job.id))
    ).scalar_one_or_none()
    if refreshed is None:
        return
    now = utc_now()
    refreshed.status = "pending"
    refreshed.attempts = max(0, refreshed.attempts - 1)
    refreshed.locked_by = None
    refreshed.locked_at = None
    refreshed.updated_at = now
    await session.commit()


async def process_next_background_job(
    session: AsyncSession,
    *,
    settings: Settings,
    worker_id: str,
) -> bool:
    """Claim and run at most one due background job."""
    job = await _claim_next_job(session, worker_id=worker_id)
    if job is None:
        return False
    try:
        result = await _execute_job_handler(session, job, settings=settings)
        now = utc_now()
        job.status = "completed"
        job.result_json = result
        job.error_detail = None
        job.finished_at = now
        job.updated_at = now
        job.locked_by = None
        job.locked_at = None
        await session.commit()
    except asyncio.CancelledError:
        _WORKER_LOGGER.info("background_job_cancelled id=%s type=%s", job.id, job.job_type)
        await _release_cancelled_job(session, job)
        raise
    except Exception as exc:
        _WORKER_LOGGER.warning(
            "background_job_failed id=%s type=%s err=%s", job.id, job.job_type, exc
        )
        await _mark_job_failed(session, job, exc)
    return True


async def run_worker_tick(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    settings: Settings,
    worker_id: str | None = None,
    metrics: MetricsRegistry | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[int, bool]:
    """Execute one cooperative worker iteration: drain webhook outbox + process one job."""
    resolved_worker = worker_id or _build_worker_id("worker")
    async with session_factory() as session:
        session.info[AUDIT_HMAC_SESSION_KEY] = settings.hostgrid_audit_hmac_key
        outbox_count = await process_due_webhook_outbox(
            session,
            settings=settings,
            metrics=metrics,
            transport=transport,
        )
    async with session_factory() as session:
        session.info[AUDIT_HMAC_SESSION_KEY] = settings.hostgrid_audit_hmac_key
        job_ran = await process_next_background_job(
            session,
            settings=settings,
            worker_id=resolved_worker,
        )
    return outbox_count, job_ran


async def _safe_worker_iteration(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    settings: Settings,
    worker_id: str,
    metrics: MetricsRegistry | None,
) -> bool:
    try:
        outbox_n, job_ran = await run_worker_tick(
            session_factory,
            settings=settings,
            worker_id=worker_id,
            metrics=metrics,
        )
        if job_ran:
            async with session_factory() as session:
                await ensure_scheduled_retention_job(
                    session,
                    interval_minutes=settings.hostgrid_auto_prune_interval_minutes,
                )
        return outbox_n > 0 or job_ran
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        _WORKER_LOGGER.warning("worker_loop_tick_error: %s", exc)
        return False


async def _wait_for_poll_or_stop(
    stop_event: asyncio.Event,
    poll_interval_sec: float,
) -> None:
    try:
        async with asyncio.timeout(poll_interval_sec):
            await stop_event.wait()
    except TimeoutError:
        return


async def _ensure_initial_retention_job(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    settings: Settings,
) -> None:
    try:
        async with session_factory() as session:
            await ensure_scheduled_retention_job(
                session,
                interval_minutes=settings.hostgrid_auto_prune_interval_minutes,
            )
    except Exception as exc:
        _WORKER_LOGGER.warning("worker_startup_retention_schedule_error: %s", exc)


async def run_worker_loop(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    settings: Settings,
    stop_event: asyncio.Event,
    metrics: MetricsRegistry | None = None,
    mode: str = "embedded",
) -> None:
    """Run cooperative background worker loop until stop_event is set."""
    worker_id = _build_worker_id(mode)
    await _ensure_initial_retention_job(session_factory, settings=settings)
    while not stop_event.is_set():
        did_work = await _safe_worker_iteration(
            session_factory,
            settings=settings,
            worker_id=worker_id,
            metrics=metrics,
        )
        if not did_work:
            await _wait_for_poll_or_stop(stop_event, settings.hostgrid_worker_poll_interval_sec)
