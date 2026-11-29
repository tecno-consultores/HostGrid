"""Operational metrics aggregation and expired auth artifact pruning service."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import delete, func, or_, select
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.observability import MetricsRegistry
from app.core.rbac import ADMIN_ONLY, ALL_USER_ROLES, ActorContext, require_roles
from app.core.security import format_rfc3339, utc_now
from app.db.models import AuditLog, Host, MfaChallenge, PatchPlan, RevokedToken
from app.schemas.ops import MaintenancePruneResponse
from app.services.patching.models import PatchPlanStatus
from app.services.worm import append_audit_log


async def collect_db_metrics_gauges(session: AsyncSession) -> dict[str, int]:
    """Collect live fleet, CVE, governance, and WORM audit gauge values."""
    hosts_total = int((await session.execute(select(func.count(Host.id)))).scalar_one())
    hosts_eol = int(
        (
            await session.execute(select(func.count(Host.id)).where(Host.eol_status == "eol"))
        ).scalar_one()
    )
    hosts_crit = int(
        (
            await session.execute(select(func.count(Host.id)).where(Host.critical_cves_count > 0))
        ).scalar_one()
    )
    pending_plans = int(
        (
            await session.execute(
                select(func.count(PatchPlan.id)).where(
                    PatchPlan.status == PatchPlanStatus.PENDING_APPROVAL.value
                )
            )
        ).scalar_one()
    )
    audit_logs_total = int(
        (await session.execute(select(func.count(AuditLog.seq_num)))).scalar_one()
    )
    return {
        "hostgrid_hosts_total": hosts_total,
        "hostgrid_hosts_eol_total": hosts_eol,
        "hostgrid_hosts_critical_cves_total": hosts_crit,
        "hostgrid_patch_plans_pending_approval_total": pending_plans,
        "hostgrid_audit_logs_total": audit_logs_total,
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


async def prune_expired_auth_artifacts(
    session: AsyncSession,
    *,
    actor: ActorContext,
) -> MaintenancePruneResponse:
    """Delete naturally expired JWT revocations and stale MFA challenges with WORM audit."""
    require_roles(actor, ADMIN_ONLY)
    now = utc_now()
    stale_consumed_cutoff = now - timedelta(hours=24)

    tok_res = await session.execute(delete(RevokedToken).where(RevokedToken.expires_at < now))
    mfa_res = await session.execute(
        delete(MfaChallenge).where(
            or_(
                MfaChallenge.expires_at < now,
                MfaChallenge.consumed_at < stale_consumed_cutoff,
            )
        )
    )
    pruned_tokens = int(tok_res.rowcount or 0) if isinstance(tok_res, CursorResult) else 0
    pruned_challenges = int(mfa_res.rowcount or 0) if isinstance(mfa_res, CursorResult) else 0

    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="ops.auth_artifacts_pruned",
        resource_type="maintenance",
        resource_id="auth_artifacts",
        details={
            "pruned_revoked_tokens": pruned_tokens,
            "pruned_mfa_challenges": pruned_challenges,
        },
    )
    await session.commit()
    return MaintenancePruneResponse(
        pruned_revoked_tokens=pruned_tokens,
        pruned_mfa_challenges=pruned_challenges,
        executed_at=format_rfc3339(now),
    )
