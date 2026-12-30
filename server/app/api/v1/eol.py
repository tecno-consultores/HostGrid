"""Offline Linux EOL catalog endpoints (/api/v1/eol)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query

from app.api.deps import DbSession, UserActor
from app.schemas.common import PaginatedResponse, sanitize_query_optional
from app.schemas.eol import (
    EolCatalogImportRequest,
    EolCatalogImportResponse,
    EolCatalogItemResponse,
    EolFleetReevaluateResponse,
)
from app.services.eol.service import (
    import_eol_catalog,
    list_eol_catalog,
    reevaluate_fleet_eol,
)

router = APIRouter(prefix="/eol", tags=["eol"])


@router.get("", response_model=PaginatedResponse[EolCatalogItemResponse])
async def get_eol_catalog(
    actor: UserActor,
    session: DbSession,
    os_family: Annotated[str | None, Query(max_length=32)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedResponse[EolCatalogItemResponse]:
    """List offline Linux End-of-Life catalog records (viewer+)."""
    return await list_eol_catalog(
        session,
        actor=actor,
        os_family=sanitize_query_optional(os_family),
        limit=limit,
        offset=offset,
    )


@router.post("/import", response_model=EolCatalogImportResponse)
async def post_import_eol_catalog(
    payload: EolCatalogImportRequest,
    actor: UserActor,
    session: DbSession,
) -> EolCatalogImportResponse:
    """Import offline Linux EOL dates and optionally re-evaluate fleet hosts (admin)."""
    return await import_eol_catalog(session, actor=actor, payload=payload)


@router.post("/reevaluate-fleet", response_model=EolFleetReevaluateResponse)
async def post_reevaluate_fleet_eol(
    actor: UserActor,
    session: DbSession,
) -> EolFleetReevaluateResponse:
    """Re-evaluate all hosts against the local offline EOL catalog (admin)."""
    return await reevaluate_fleet_eol(session, actor=actor)
