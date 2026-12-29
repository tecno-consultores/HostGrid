"""HTTP MCP JSON-RPC 2.0 endpoint (/api/v1/mcp)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Response
from fastapi.responses import JSONResponse

from app.api.deps import AppSettings, DbSession, UserActor
from app.mcp.dispatcher import dispatch_mcp_request

router = APIRouter(prefix="/mcp", tags=["mcp"])


@router.post("")
async def post_mcp_rpc(
    raw_payload: dict[str, Any],
    actor: UserActor,
    session: DbSession,
    settings: AppSettings,
) -> Response:
    """Dispatch an authenticated MCP JSON-RPC 2.0 message using the caller's RBAC role."""
    reply = await dispatch_mcp_request(
        session,
        actor=actor,
        raw_payload=raw_payload,
        settings=settings,
    )
    if reply is None:
        return Response(status_code=202)
    return JSONResponse(status_code=200, content=reply)
