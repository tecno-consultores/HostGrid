"""Fleet and host detail endpoints (/api/v1/hosts)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Body, Query, Response, status

from app.api.deps import DbSession, UserActor
from app.schemas.common import PaginatedResponse, sanitize_query_optional
from app.schemas.enrollment import HostCredentialRevokeRequest, HostCredentialRevokeResponse
from app.schemas.host import (
    HostDetailResponse,
    HostListResponse,
    HostUpdateRequest,
)
from app.schemas.snapshot import PackageRecordResponse, SnapshotSummaryResponse
from app.services.enrollment_service import revoke_host_credential
from app.services.host_service import (
    HostFilterParams,
    delete_host,
    get_host_detail,
    list_host_snapshots,
    list_hosts,
    list_snapshot_packages,
    update_host,
)

router = APIRouter(prefix="/hosts", tags=["hosts"])


@router.get("", response_model=HostListResponse)
async def get_hosts(
    actor: UserActor,
    session: DbSession,
    search: Annotated[str | None, Query(max_length=128)] = None,
    os_family: Annotated[str | None, Query(max_length=32)] = None,
    eol_status: Annotated[str | None, Query(max_length=24)] = None,
    connectivity_mode: Annotated[str | None, Query(max_length=16)] = None,
    repo_access_ok: Annotated[bool | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> HostListResponse:
    """List fleet servers with optional filtering and full-fleet SQL KPI summary."""
    filters = HostFilterParams(
        search=sanitize_query_optional(search),
        os_family=sanitize_query_optional(os_family),
        eol_status=sanitize_query_optional(eol_status),
        connectivity_mode=sanitize_query_optional(connectivity_mode),
        repo_access_ok=repo_access_ok,
        limit=limit,
        offset=offset,
    )
    return await list_hosts(session, actor=actor, filters=filters)


@router.get("/{host_id}", response_model=HostDetailResponse)
async def host_detail(
    host_id: UUID,
    actor: UserActor,
    session: DbSession,
) -> HostDetailResponse:
    """Get single host details including Capability Probe."""
    return await get_host_detail(session, actor=actor, host_id=host_id)


@router.patch("/{host_id}", response_model=HostDetailResponse)
async def modify_host(
    host_id: UUID,
    payload: HostUpdateRequest,
    actor: UserActor,
    session: DbSession,
) -> HostDetailResponse:
    """Update host inventory metadata (operator/admin)."""
    return await update_host(session, actor=actor, host_id=host_id, payload=payload)


@router.delete("/{host_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_host(
    host_id: UUID,
    actor: UserActor,
    session: DbSession,
) -> Response:
    """Delete a host and dependent telemetry records (admin only)."""
    await delete_host(session, actor=actor, host_id=host_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{host_id}/snapshots", response_model=PaginatedResponse[SnapshotSummaryResponse])
async def host_snapshots(
    host_id: UUID,
    actor: UserActor,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedResponse[SnapshotSummaryResponse]:
    """Get snapshot timeline for a host."""
    return await list_host_snapshots(
        session,
        actor=actor,
        host_id=host_id,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{host_id}/packages",
    response_model=PaginatedResponse[PackageRecordResponse],
)
async def host_latest_packages(
    host_id: UUID,
    actor: UserActor,
    session: DbSession,
    search: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedResponse[PackageRecordResponse]:
    """Get SBOM packages from the host's latest snapshot."""
    detail = await get_host_detail(session, actor=actor, host_id=host_id)
    if detail.latest_snapshot_id is None:
        return PaginatedResponse(items=[], total=0, limit=limit, offset=offset)
    return await list_snapshot_packages(
        session,
        actor=actor,
        snapshot_id=detail.latest_snapshot_id,
        search=sanitize_query_optional(search),
        limit=limit,
        offset=offset,
    )


@router.post("/{host_id}/revoke-credential", response_model=HostCredentialRevokeResponse)
async def revoke_credential(
    host_id: UUID,
    actor: UserActor,
    session: DbSession,
    payload: Annotated[HostCredentialRevokeRequest | None, Body()] = None,
) -> HostCredentialRevokeResponse:
    """Revoke an enrolled host's active agent credential immediately (operator/admin)."""
    return await revoke_host_credential(
        session,
        actor=actor,
        host_id=host_id,
        payload=payload or HostCredentialRevokeRequest(),
    )
