# SPDX-License-Identifier: GPL-3.0-only
"""Operational metrics aggregation and Day-2 retention pruning service."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import Executable, delete, desc, func, or_, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.observability import MetricsRegistry
from app.core.rbac import ADMIN_ONLY, ALL_USER_ROLES, ActorContext, require_roles
from app.core.security import format_rfc3339, utc_now
from app.db.models import (
    AlertDelivery,
    AuditLog,
    BackgroundJob,
    Finding,
    Host,
    HostCveMatch,
    IdempotencyRecord,
    MfaChallenge,
    PatchPlan,
    RevokedToken,
    Snapshot,
    SnapshotDriftItem,
    SnapshotPackage,
    WebhookOutbox,
)
from app.schemas.ops import MaintenancePruneResponse
from app.services.patching.models import PatchPlanStatus
from app.services.rate_limit_store import prune_stale_rate_limit_hits
from app.services.worm import append_audit_log

_PRUNE_BATCH_SIZE = 200
_TERMINAL_JOB_STATUSES = ("completed", "failed")
_TERMINAL_OUTBOX_STATUSES = ("delivered", "dead_letter", "skipped_ssrf")


@dataclass(frozen=True)
class _RetentionCounts:
    revoked_tokens: int
    mfa_challenges: int
    snapshots: int
    alert_deliveries: int
    idempotency_records: int
    background_jobs: int
    webhook_outbox: int


async def _scalar_count(session: AsyncSession, stmt: Executable) -> int:
    res = await session.execute(stmt)
    return int(res.scalar_one())


async def collect_db_metrics_gauges(session: AsyncSession) -> dict[str, int]:
    """Collect live fleet, CVE, governance, queue, and WORM audit gauge values."""
    hosts_total = await _scalar_count(session, select(func.count(Host.id)))
    hosts_eol = await _scalar_count(
        session, select(func.count(Host.id)).where(Host.eol_status == "eol")
    )
    hosts_crit = await _scalar_count(
        session, select(func.count(Host.id)).where(Host.critical_cves_count > 0)
    )
    pending_plans = await _scalar_count(
        session,
        select(func.count(PatchPlan.id)).where(
            PatchPlan.status == PatchPlanStatus.PENDING_APPROVAL.value
        ),
    )
    audit_logs_total = await _scalar_count(session, select(func.count(AuditLog.seq_num)))
    jobs_pending = await _scalar_count(
        session,
        select(func.count(BackgroundJob.id)).where(
            BackgroundJob.status.in_(("pending", "running"))
        ),
    )
    outbox_pending = await _scalar_count(
        session,
        select(func.count(WebhookOutbox.id)).where(
            WebhookOutbox.status.in_(("pending", "retrying", "in_progress"))
        ),
    )
    return {
        "hostgrid_hosts_total": hosts_total,
        "hostgrid_hosts_eol_total": hosts_eol,
        "hostgrid_hosts_critical_cves_total": hosts_crit,
        "hostgrid_patch_plans_pending_approval_total": pending_plans,
        "hostgrid_audit_logs_total": audit_logs_total,
        "hostgrid_background_jobs_pending_total": jobs_pending,
        "hostgrid_webhook_outbox_pending_total": outbox_pending,
    }


async def render_authenticated_metrics(
    session: AsyncSession,
    *,
    actor: ActorContext,
    registry: MetricsRegistry,
) -> str:
    """Render Prometheus 0.0.4 metrics text for any authenticated console user."""
    require_roles(actor, ALL_USER_ROLES)
    gauges = await collect_db_metrics_gauges(session)
    return registry.render_prometheus(gauges)


def _rowcount(result: object) -> int:
    return int(result.rowcount or 0) if isinstance(result, CursorResult) else 0


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


async def _collect_prunable_snapshot_ids(
    session: AsyncSession,
    *,
    cutoff: datetime,
    min_keep_per_host: int,
) -> list[UUID]:
    host_ids = (await session.execute(select(Host.id))).scalars().all()
    prunable: list[UUID] = []
    for host_id in host_ids:
        rows = (
            await session.execute(
                select(Snapshot.id, Snapshot.ingested_at)
                .where(Snapshot.host_id == host_id)
                .order_by(desc(Snapshot.ingested_at), desc(Snapshot.id))
            )
        ).all()
        for snap_id, ingested_at in rows[min_keep_per_host:]:
            if _as_utc(ingested_at) < cutoff:
                prunable.append(snap_id)
    return prunable


async def _delete_snapshot_batch(session: AsyncSession, snap_ids: list[UUID]) -> int:
    if not snap_ids:
        return 0
    await session.execute(
        delete(SnapshotDriftItem).where(
            or_(
                SnapshotDriftItem.snapshot_id.in_(snap_ids),
                SnapshotDriftItem.previous_snapshot_id.in_(snap_ids),
            )
        )
    )
    await session.execute(delete(HostCveMatch).where(HostCveMatch.snapshot_id.in_(snap_ids)))
    await session.execute(delete(Finding).where(Finding.snapshot_id.in_(snap_ids)))
    await session.execute(delete(SnapshotPackage).where(SnapshotPackage.snapshot_id.in_(snap_ids)))
    await session.execute(
        update(Snapshot)
        .where(Snapshot.previous_snapshot_id.in_(snap_ids))
        .values(previous_snapshot_id=None)
    )
    await session.flush()
    res = await session.execute(delete(Snapshot).where(Snapshot.id.in_(snap_ids)))
    return _rowcount(res)


async def _purge_snapshots_in_batches(
    session: AsyncSession,
    snap_ids: list[UUID],
) -> int:
    total = 0
    for start in range(0, len(snap_ids), _PRUNE_BATCH_SIZE):
        total += await _delete_snapshot_batch(session, snap_ids[start : start + _PRUNE_BATCH_SIZE])
    return total


def _resolve_retention_windows(
    settings: Settings | None,
) -> tuple[int, int, int, int]:
    if settings is None:
        return 90, 5, 90, 7
    return (
        settings.hostgrid_snapshot_retention_days,
        settings.hostgrid_min_snapshots_per_host,
        settings.hostgrid_alert_delivery_retention_days,
        settings.hostgrid_idempotency_retention_days,
    )


async def _count_retention_candidates(
    session: AsyncSession,
    *,
    now: datetime,
    snap_ids: list[UUID],
    alert_cutoff: datetime,
    idem_cutoff: datetime,
) -> _RetentionCounts:
    stale_consumed = now - timedelta(hours=24)
    tokens = await _scalar_count(
        session, select(func.count(RevokedToken.jti)).where(RevokedToken.expires_at < now)
    )
    challenges = await _scalar_count(
        session,
        select(func.count(MfaChallenge.id)).where(
            or_(MfaChallenge.expires_at < now, MfaChallenge.consumed_at < stale_consumed)
        ),
    )
    deliveries = await _scalar_count(
        session,
        select(func.count(AlertDelivery.id)).where(AlertDelivery.delivered_at < alert_cutoff),
    )
    idems = await _scalar_count(
        session,
        select(func.count(IdempotencyRecord.id)).where(
            IdempotencyRecord.created_at < idem_cutoff
        ),
    )
    jobs = await _scalar_count(
        session,
        select(func.count(BackgroundJob.id)).where(
            BackgroundJob.status.in_(_TERMINAL_JOB_STATUSES),
            BackgroundJob.updated_at < alert_cutoff,
        ),
    )
    outbox = await _scalar_count(
        session,
        select(func.count(WebhookOutbox.id)).where(
            WebhookOutbox.status.in_(_TERMINAL_OUTBOX_STATUSES),
            WebhookOutbox.updated_at < alert_cutoff,
        ),
    )
    return _RetentionCounts(
        revoked_tokens=tokens,
        mfa_challenges=challenges,
        snapshots=len(snap_ids),
        alert_deliveries=deliveries,
        idempotency_records=idems,
        background_jobs=jobs,
        webhook_outbox=outbox,
    )


async def _execute_retention_deletes(
    session: AsyncSession,
    *,
    now: datetime,
    snap_ids: list[UUID],
    alert_cutoff: datetime,
    idem_cutoff: datetime,
) -> _RetentionCounts:
    stale_consumed = now - timedelta(hours=24)
    tok_res = await session.execute(delete(RevokedToken).where(RevokedToken.expires_at < now))
    mfa_res = await session.execute(
        delete(MfaChallenge).where(
            or_(MfaChallenge.expires_at < now, MfaChallenge.consumed_at < stale_consumed)
        )
    )
    snaps = await _purge_snapshots_in_batches(session, snap_ids)
    deliv_res = await session.execute(
        delete(AlertDelivery).where(AlertDelivery.delivered_at < alert_cutoff)
    )
    idem_res = await session.execute(
        delete(IdempotencyRecord).where(IdempotencyRecord.created_at < idem_cutoff)
    )
    jobs_res = await session.execute(
        delete(BackgroundJob).where(
            BackgroundJob.status.in_(_TERMINAL_JOB_STATUSES),
            BackgroundJob.updated_at < alert_cutoff,
        )
    )
    outbox_res = await session.execute(
        delete(WebhookOutbox).where(
            WebhookOutbox.status.in_(_TERMINAL_OUTBOX_STATUSES),
            WebhookOutbox.updated_at < alert_cutoff,
        )
    )
    await prune_stale_rate_limit_hits(session, now=now)
    return _RetentionCounts(
        revoked_tokens=_rowcount(tok_res),
        mfa_challenges=_rowcount(mfa_res),
        snapshots=snaps,
        alert_deliveries=_rowcount(deliv_res),
        idempotency_records=_rowcount(idem_res),
        background_jobs=_rowcount(jobs_res),
        webhook_outbox=_rowcount(outbox_res),
    )


async def run_retention_prune_internal(
    session: AsyncSession,
    *,
    actor_id: UUID | None,
    actor_username: str,
    settings: Settings | None = None,
    dry_run: bool = False,
) -> MaintenancePruneResponse:
    """Execute or simulate full Day-2 retention pruning with WORM audit logging."""
    now = utc_now()
    snap_days, min_keep, alert_days, idem_days = _resolve_retention_windows(settings)
    snap_cutoff = now - timedelta(days=snap_days)
    alert_cutoff = now - timedelta(days=alert_days)
    idem_cutoff = now - timedelta(days=idem_days)

    snap_ids = await _collect_prunable_snapshot_ids(
        session, cutoff=snap_cutoff, min_keep_per_host=min_keep
    )
    if dry_run:
        counts = await _count_retention_candidates(
            session,
            now=now,
            snap_ids=snap_ids,
            alert_cutoff=alert_cutoff,
            idem_cutoff=idem_cutoff,
        )
    else:
        counts = await _execute_retention_deletes(
            session,
            now=now,
            snap_ids=snap_ids,
            alert_cutoff=alert_cutoff,
            idem_cutoff=idem_cutoff,
        )
        await append_audit_log(
            session,
            actor_id=actor_id,
            actor_username=actor_username,
            action="ops.auth_artifacts_pruned",
            resource_type="maintenance",
            resource_id="retention_prune",
            details={
                "pruned_revoked_tokens": counts.revoked_tokens,
                "pruned_mfa_challenges": counts.mfa_challenges,
                "pruned_snapshots": counts.snapshots,
                "pruned_alert_deliveries": counts.alert_deliveries,
                "pruned_idempotency_records": counts.idempotency_records,
                "pruned_background_jobs": counts.background_jobs,
                "pruned_webhook_outbox": counts.webhook_outbox,
            },
        )
        await session.commit()

    return MaintenancePruneResponse(
        pruned_revoked_tokens=counts.revoked_tokens,
        pruned_mfa_challenges=counts.mfa_challenges,
        pruned_snapshots=counts.snapshots,
        pruned_alert_deliveries=counts.alert_deliveries,
        pruned_idempotency_records=counts.idempotency_records,
        pruned_background_jobs=counts.background_jobs,
        pruned_webhook_outbox=counts.webhook_outbox,
        dry_run=dry_run,
        executed_at=format_rfc3339(now),
    )


async def prune_expired_auth_artifacts(
    session: AsyncSession,
    *,
    actor: ActorContext,
    settings: Settings | None = None,
    dry_run: bool = False,
) -> MaintenancePruneResponse:
    """Purge expired auth, snapshot, delivery, and idempotency artifacts (admin only)."""
    require_roles(actor, ADMIN_ONLY)
    return await run_retention_prune_internal(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        settings=settings,
        dry_run=dry_run,
    )
