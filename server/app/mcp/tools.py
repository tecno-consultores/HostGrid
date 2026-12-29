"""MCP tool definitions bound directly to RBAC-enforced domain services."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.rbac import ActorContext
from app.db.base import AUDIT_HMAC_SESSION_KEY
from app.mcp.schemas import (
    EmptyArgs,
    ExportReportArgs,
    HostIdArgs,
    ListEolArgs,
    ListHostsArgs,
    ListPatchPlansArgs,
    ProposePatchPlanArgs,
    SearchCvesArgs,
    SnapshotFindingsArgs,
    SnapshotIdArgs,
)
from app.schemas.common import StrictBaseModel
from app.schemas.patching import PatchPlanCreateRequest
from app.services.cve.matcher import search_cves_across_fleet
from app.services.drift.engine import get_snapshot_drift
from app.services.eol.service import list_eol_catalog
from app.services.host_service import (
    HostFilterParams,
    export_host_report,
    get_host_detail,
    list_hosts,
    list_snapshot_findings,
)
from app.services.patching.service import create_patch_plan, list_patch_plans
from app.services.worm import verify_audit_chain

ToolHandler = Callable[[AsyncSession, ActorContext, Any], Awaitable[dict[str, Any]]]


@dataclass(frozen=True)
class McpToolSpec:
    """Declarative specification for an exposed HostGrid MCP tool."""

    name: str
    description: str
    input_model: type[StrictBaseModel]
    read_only: bool
    destructive: bool
    idempotent: bool
    handler: ToolHandler


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return value
    return {"content": str(value)}


async def _run_list_hosts(
    session: AsyncSession, actor: ActorContext, args: ListHostsArgs
) -> dict[str, Any]:
    filters = HostFilterParams(
        search=args.search,
        os_family=args.os_family,
        eol_status=args.eol_status,
        connectivity_mode=args.connectivity_mode,
        repo_access_ok=args.repo_access_ok,
        limit=args.limit,
        offset=args.offset,
    )
    return _as_dict(await list_hosts(session, actor=actor, filters=filters))


async def _run_get_host_detail(
    session: AsyncSession, actor: ActorContext, args: HostIdArgs
) -> dict[str, Any]:
    return _as_dict(await get_host_detail(session, actor=actor, host_id=args.host_id))


async def _run_get_snapshot_drift(
    session: AsyncSession, actor: ActorContext, args: SnapshotIdArgs
) -> dict[str, Any]:
    return _as_dict(await get_snapshot_drift(session, actor=actor, snapshot_id=args.snapshot_id))


async def _run_list_snapshot_findings(
    session: AsyncSession, actor: ActorContext, args: SnapshotFindingsArgs
) -> dict[str, Any]:
    res = await list_snapshot_findings(
        session,
        actor=actor,
        snapshot_id=args.snapshot_id,
        severity=args.severity,
        category=args.category,
        limit=args.limit,
        offset=args.offset,
    )
    return _as_dict(res)


async def _run_search_cves(
    session: AsyncSession, actor: ActorContext, args: SearchCvesArgs
) -> dict[str, Any]:
    return _as_dict(await search_cves_across_fleet(session, actor=actor, query=args.query))


async def _run_export_host_report(
    session: AsyncSession, actor: ActorContext, args: ExportReportArgs
) -> dict[str, Any]:
    res = await export_host_report(
        session,
        actor=actor,
        host_id=args.host_id,
        report_format=args.report_format,
    )
    if isinstance(res, str):
        return {"format": args.report_format, "content": res}
    return _as_dict(res)


async def _run_list_eol_catalog(
    session: AsyncSession, actor: ActorContext, args: ListEolArgs
) -> dict[str, Any]:
    res = await list_eol_catalog(
        session,
        actor=actor,
        os_family=args.os_family,
        limit=args.limit,
        offset=args.offset,
    )
    return _as_dict(res)


async def _run_verify_worm_audit(
    session: AsyncSession, actor: ActorContext, _args: EmptyArgs
) -> dict[str, Any]:
    bound_key = (
        str(session.info[AUDIT_HMAC_SESSION_KEY])
        if AUDIT_HMAC_SESSION_KEY in session.info
        else None
    )
    return _as_dict(await verify_audit_chain(session, actor=actor, hmac_key=bound_key))


async def _run_list_patch_plans(
    session: AsyncSession, actor: ActorContext, args: ListPatchPlansArgs
) -> dict[str, Any]:
    res = await list_patch_plans(
        session,
        actor=actor,
        status_filter=args.status,
        limit=args.limit,
        offset=args.offset,
    )
    return _as_dict(res)


async def _run_propose_patch_plan(
    session: AsyncSession, actor: ActorContext, args: ProposePatchPlanArgs
) -> dict[str, Any]:
    payload = PatchPlanCreateRequest(
        title=args.title,
        target_host_ids=args.target_host_ids,
        packages=args.packages,
        canary_percent=args.canary_percent,
        max_wave_percent=args.max_wave_percent,
        safe_mode_enabled=args.safe_mode_enabled,
        max_failed_hosts=args.max_failed_hosts,
        rollback_on_unreachable=args.rollback_on_unreachable,
    )
    idem = str(args.idempotency_key) if args.idempotency_key is not None else None
    plan = await create_patch_plan(
        session,
        actor=actor,
        payload=payload,
        idempotency_key=idem,
    )
    return _as_dict(plan)


MCP_TOOLS: tuple[McpToolSpec, ...] = (
    McpToolSpec(
        name="list_hosts",
        description=(
            "List monitored Linux hosts with optional OS, EOL, connectivity, and repo filters."
        ),
        input_model=ListHostsArgs,
        read_only=True,
        destructive=False,
        idempotent=True,
        handler=_run_list_hosts,
    ),
    McpToolSpec(
        name="get_host_detail",
        description=(
            "Retrieve host hardware/OS metadata, Capability Probe, and latest snapshot summary."
        ),
        input_model=HostIdArgs,
        read_only=True,
        destructive=False,
        idempotent=True,
        handler=_run_get_host_detail,
    ),
    McpToolSpec(
        name="get_snapshot_drift",
        description=(
            "Compute security posture drift (new, resolved, persisted findings) for a snapshot."
        ),
        input_model=SnapshotIdArgs,
        read_only=True,
        destructive=False,
        idempotent=True,
        handler=_run_get_snapshot_drift,
    ),
    McpToolSpec(
        name="list_snapshot_findings",
        description=(
            "List normalized findings for a snapshot with optional severity/category filters."
        ),
        input_model=SnapshotFindingsArgs,
        read_only=True,
        destructive=False,
        idempotent=True,
        handler=_run_list_snapshot_findings,
    ),
    McpToolSpec(
        name="search_cves",
        description="Reverse search impacted fleet hosts by CVE identifier or package name.",
        input_model=SearchCvesArgs,
        read_only=True,
        destructive=False,
        idempotent=True,
        handler=_run_search_cves,
    ),
    McpToolSpec(
        name="export_host_report",
        description=(
            "Export latest host security posture report in json, sarif, markdown, or html format."
        ),
        input_model=ExportReportArgs,
        read_only=True,
        destructive=False,
        idempotent=True,
        handler=_run_export_host_report,
    ),
    McpToolSpec(
        name="list_eol_catalog",
        description="List offline Linux distribution End-of-Life reference entries.",
        input_model=ListEolArgs,
        read_only=True,
        destructive=False,
        idempotent=True,
        handler=_run_list_eol_catalog,
    ),
    McpToolSpec(
        name="verify_worm_audit",
        description="Verify full HMAC/SHA-256 hash-chain integrity of the WORM audit log.",
        input_model=EmptyArgs,
        read_only=True,
        destructive=False,
        idempotent=True,
        handler=_run_verify_worm_audit,
    ),
    McpToolSpec(
        name="list_patch_plans",
        description="List governed patching plans and current state machine progress.",
        input_model=ListPatchPlansArgs,
        read_only=True,
        destructive=False,
        idempotent=True,
        handler=_run_list_patch_plans,
    ),
    McpToolSpec(
        name="propose_patch_plan",
        description=(
            "Create a governed PatchPlan (operator/admin only) that still requires dry-run and "
            "human Maker-Checker approval before execution."
        ),
        input_model=ProposePatchPlanArgs,
        read_only=False,
        destructive=False,
        idempotent=True,
        handler=_run_propose_patch_plan,
    ),
)

MCP_TOOL_BY_NAME: dict[str, McpToolSpec] = {spec.name: spec for spec in MCP_TOOLS}
