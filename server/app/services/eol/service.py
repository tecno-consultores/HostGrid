"""Offline EOL catalog listing, import, and fleet re-evaluation services."""

from __future__ import annotations

from decimal import Decimal
from typing import Literal

from sqlalchemy import delete, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.rbac import ADMIN_ONLY, ALL_USER_ROLES, ActorContext, require_roles
from app.db.models import EolCatalog, Finding, Host, Snapshot, SnapshotDriftItem
from app.schemas.common import PaginatedResponse
from app.schemas.eol import (
    EolCatalogEntryIn,
    EolCatalogImportRequest,
    EolCatalogImportResponse,
    EolCatalogItemResponse,
    EolFleetReevaluateResponse,
)
from app.services.drift.engine import (
    FindingDigest,
    compute_drift_items,
    load_previous_finding_digests,
)
from app.services.eol.detector import (
    EolEvaluation,
    evaluate_eol_offline,
    evaluate_host_eol,
    normalize_os_version_key,
)
from app.services.normalizer.scoring import ScoringContext, deduplicate_and_score
from app.services.worm import append_audit_log


def _computed_eol_status(entry: EolCatalog) -> Literal["supported", "approaching_eol", "eol"]:
    evaluation = evaluate_eol_offline(
        os_family=entry.os_family,
        os_version=entry.os_version,
        standard_eol_date=entry.standard_eol_date,
    )
    if evaluation.status in {"eol", "approaching_eol"}:
        return evaluation.status  # type: ignore[return-value]
    return "supported"


def _serialize_eol_item(entry: EolCatalog) -> EolCatalogItemResponse:
    return EolCatalogItemResponse(
        id=entry.id,
        os_family=entry.os_family,
        os_version=entry.os_version,
        codename=entry.codename,
        release_date=entry.release_date.isoformat() if entry.release_date is not None else None,
        standard_eol_date=entry.standard_eol_date.isoformat(),
        extended_eol_date=(
            entry.extended_eol_date.isoformat() if entry.extended_eol_date is not None else None
        ),
        notes=entry.notes,
        computed_status=_computed_eol_status(entry),
    )


async def list_eol_catalog(
    session: AsyncSession,
    *,
    actor: ActorContext,
    os_family: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> PaginatedResponse[EolCatalogItemResponse]:
    """List offline EOL lifecycle records with optional OS family filter."""
    require_roles(actor, ALL_USER_ROLES)
    clauses = []
    if os_family and os_family.strip():
        clauses.append(EolCatalog.os_family == os_family.strip().lower())
    total = int(
        (await session.execute(select(func.count(EolCatalog.id)).where(*clauses))).scalar_one()
    )
    rows = (
        await session.execute(
            select(EolCatalog)
            .where(*clauses)
            .order_by(EolCatalog.os_family.asc(), EolCatalog.os_version.asc())
            .limit(limit)
            .offset(offset)
        )
    ).scalars().all()
    return PaginatedResponse(
        items=[_serialize_eol_item(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


async def _upsert_eol_entry(session: AsyncSession, entry: EolCatalogEntryIn) -> None:
    family = entry.os_family.strip().lower()
    ver_key = normalize_os_version_key(family, entry.os_version)
    existing = (
        await session.execute(
            select(EolCatalog).where(
                EolCatalog.os_family == family,
                EolCatalog.os_version == ver_key,
            )
        )
    ).scalar_one_or_none()
    if existing is None:
        session.add(
            EolCatalog(
                os_family=family,
                os_version=ver_key,
                codename=entry.codename,
                release_date=entry.release_date,
                standard_eol_date=entry.standard_eol_date,
                extended_eol_date=entry.extended_eol_date,
                notes=entry.notes,
            )
        )
        return
    existing.codename = entry.codename
    existing.release_date = entry.release_date
    existing.standard_eol_date = entry.standard_eol_date
    existing.extended_eol_date = entry.extended_eol_date
    existing.notes = entry.notes


async def _recompute_snapshot_drift(session: AsyncSession, snapshot: Snapshot) -> None:
    await session.flush()
    curr_rows = (
        await session.execute(select(Finding).where(Finding.snapshot_id == snapshot.id))
    ).scalars().all()
    curr_digests = [
        FindingDigest(
            fingerprint=row.fingerprint,
            severity=row.severity,
            category=row.category,
            title=row.title,
        )
        for row in curr_rows
    ]
    prev_digests = await load_previous_finding_digests(session, snapshot.previous_snapshot_id)
    drift = compute_drift_items(
        snapshot_id=snapshot.id,
        previous_snapshot_id=snapshot.previous_snapshot_id,
        current_findings=curr_digests,
        previous_findings=prev_digests,
    )
    await session.execute(
        delete(SnapshotDriftItem).where(SnapshotDriftItem.snapshot_id == snapshot.id)
    )
    session.add_all(drift.items)


async def _refresh_host_eol_findings(
    session: AsyncSession,
    host: Host,
    eol_eval: EolEvaluation,
) -> None:
    latest = (
        await session.execute(
            select(Snapshot)
            .where(Snapshot.host_id == host.id)
            .order_by(desc(Snapshot.ingested_at), desc(Snapshot.id))
            .limit(1)
        )
    ).scalar_one_or_none()
    if latest is None:
        return

    await session.execute(
        delete(Finding).where(
            Finding.snapshot_id == latest.id,
            Finding.source_tool == "eol_engine",
        )
    )
    if eol_eval.finding is not None:
        ctx = ScoringContext(is_eol=(eol_eval.status == "eol"), environment=host.environment)
        scored = deduplicate_and_score([eol_eval.finding], ctx)
        session.add_all(
            [
                Finding(
                    snapshot_id=latest.id,
                    host_id=host.id,
                    fingerprint=item.finding.fingerprint,
                    rule_id=item.finding.rule_id,
                    source_tool=item.finding.source_tool,
                    category=item.finding.category,
                    severity=item.severity,
                    base_severity=item.finding.base_severity,
                    confidence=item.finding.confidence,
                    title=item.finding.title,
                    description=item.finding.description,
                    evidence_json=item.finding.evidence,
                    remediation=item.finding.remediation,
                    reference_ids_json=item.finding.reference_ids,
                    contextual_score=Decimal(f"{item.contextual_score:.2f}"),
                    contextual_factors_json=item.contextual_factors,
                )
                for item in scored
            ]
        )
    await _recompute_snapshot_drift(session, latest)


async def _reevaluate_hosts_eol(session: AsyncSession) -> tuple[int, int, int]:
    hosts = (await session.execute(select(Host).order_by(Host.hostname.asc()))).scalars().all()
    eol_count = 0
    approaching_count = 0
    for host in hosts:
        evaluation = await evaluate_host_eol(
            session,
            os_family=host.os_family,
            os_version=host.os_version,
        )
        host.eol_status = evaluation.status
        host.eol_date = evaluation.eol_date
        if evaluation.status == "eol":
            eol_count += 1
        elif evaluation.status == "approaching_eol":
            approaching_count += 1
        await _refresh_host_eol_findings(session, host, evaluation)
    return len(hosts), eol_count, approaching_count


async def import_eol_catalog(
    session: AsyncSession,
    *,
    actor: ActorContext,
    payload: EolCatalogImportRequest,
) -> EolCatalogImportResponse:
    """Upsert offline Linux EOL entries and optionally re-evaluate fleet hosts."""
    require_roles(actor, ADMIN_ONLY)
    for entry in payload.entries:
        await _upsert_eol_entry(session, entry)
    await session.flush()

    hosts_reevaluated = 0
    eol_count = 0
    approaching_count = 0
    if payload.reevaluate_fleet:
        hosts_reevaluated, eol_count, approaching_count = await _reevaluate_hosts_eol(session)

    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="eol_catalog.imported",
        resource_type="eol_catalog",
        resource_id="offline_import",
        details={
            "upserted": len(payload.entries),
            "reevaluate_fleet": payload.reevaluate_fleet,
            "hosts_reevaluated": hosts_reevaluated,
            "eol_hosts_count": eol_count,
            "approaching_eol_count": approaching_count,
        },
    )
    await session.commit()
    return EolCatalogImportResponse(
        upserted=len(payload.entries),
        hosts_reevaluated=hosts_reevaluated,
        eol_hosts_count=eol_count,
        approaching_eol_count=approaching_count,
    )


async def reevaluate_fleet_eol(
    session: AsyncSession,
    *,
    actor: ActorContext,
) -> EolFleetReevaluateResponse:
    """Re-evaluate EOL status and findings for all hosts against eol_catalog."""
    require_roles(actor, ADMIN_ONLY)
    hosts_reevaluated, eol_count, approaching_count = await _reevaluate_hosts_eol(session)
    await append_audit_log(
        session,
        actor_id=actor.actor_id,
        actor_username=actor.username,
        action="eol_catalog.fleet_reevaluated",
        resource_type="eol_catalog",
        resource_id="fleet_reevaluate",
        details={
            "hosts_reevaluated": hosts_reevaluated,
            "eol_hosts_count": eol_count,
            "approaching_eol_count": approaching_count,
        },
    )
    await session.commit()
    return EolFleetReevaluateResponse(
        hosts_reevaluated=hosts_reevaluated,
        eol_hosts_count=eol_count,
        approaching_eol_count=approaching_count,
    )
