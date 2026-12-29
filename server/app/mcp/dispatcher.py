"""JSON-RPC 2.0 dispatcher for HostGrid Model Context Protocol (MCP) server."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import DomainError
from app.core.rbac import ActorContext
from app.db.base import AUDIT_HMAC_SESSION_KEY
from app.mcp.schemas import McpJsonRpcRequest, McpToolCallParams
from app.mcp.tools import MCP_TOOL_BY_NAME, MCP_TOOLS, McpToolSpec

MCP_PROTOCOL_VERSION = "2025-03-26"
_DOMAIN_ERROR_CODES: dict[int, int] = {
    403: -32003,
    404: -32004,
    409: -32009,
    422: -32602,
}


def jsonrpc_error(
    req_id: str | int | None,
    code: int,
    message: str,
) -> dict[str, Any]:
    """Build a standard JSON-RPC 2.0 error envelope."""
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _jsonrpc_result(req_id: str | int | None, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _serialize_tool_spec(spec: McpToolSpec) -> dict[str, Any]:
    return {
        "name": spec.name,
        "description": spec.description,
        "inputSchema": spec.input_model.model_json_schema(),
        "annotations": {
            "readOnlyHint": spec.read_only,
            "destructiveHint": spec.destructive,
            "idempotentHint": spec.idempotent,
            "openWorldHint": False,
        },
    }


async def _handle_initialize(
    _session: AsyncSession, _actor: ActorContext, req: McpJsonRpcRequest
) -> dict[str, Any]:
    return _jsonrpc_result(
        req.id,
        {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "hostgrid-mcp", "version": "0.3.2"},
        },
    )


async def _handle_ping(
    _session: AsyncSession, _actor: ActorContext, req: McpJsonRpcRequest
) -> dict[str, Any]:
    return _jsonrpc_result(req.id, {})


async def _handle_initialized(
    _session: AsyncSession, _actor: ActorContext, req: McpJsonRpcRequest
) -> dict[str, Any] | None:
    if req.id is None:
        return None
    return _jsonrpc_result(req.id, {})


async def _handle_tools_list(
    _session: AsyncSession, _actor: ActorContext, req: McpJsonRpcRequest
) -> dict[str, Any]:
    return _jsonrpc_result(
        req.id,
        {"tools": [_serialize_tool_spec(spec) for spec in MCP_TOOLS]},
    )


async def _handle_tools_call(
    session: AsyncSession, actor: ActorContext, req: McpJsonRpcRequest
) -> dict[str, Any]:
    try:
        call_params = McpToolCallParams.model_validate(req.params)
    except ValidationError as exc:
        return jsonrpc_error(req.id, -32602, f"Invalid tools/call params: {exc.errors()[0]['msg']}")

    spec = MCP_TOOL_BY_NAME.get(call_params.name)
    if spec is None:
        return jsonrpc_error(req.id, -32601, f"Unknown MCP tool: {call_params.name}")

    try:
        parsed_args = spec.input_model.model_validate(call_params.arguments)
    except ValidationError as exc:
        first_err = exc.errors()[0]
        return jsonrpc_error(req.id, -32602, f"Invalid tool arguments: {first_err['msg']}")

    try:
        data = await spec.handler(session, actor, parsed_args)
    except DomainError as exc:
        code = _DOMAIN_ERROR_CODES.get(exc.status_code, -32000)
        return jsonrpc_error(req.id, code, exc.detail)

    text = data["content"] if set(data.keys()) == {"format", "content"} else json.dumps(
        data, ensure_ascii=False
    )
    return _jsonrpc_result(
        req.id,
        {
            "content": [{"type": "text", "text": str(text)}],
            "structuredContent": data,
            "isError": False,
        },
    )


RpcHandler = Callable[
    [AsyncSession, ActorContext, McpJsonRpcRequest],
    Awaitable[dict[str, Any] | None],
]

_METHOD_HANDLERS: dict[str, RpcHandler] = {
    "initialize": _handle_initialize,
    "ping": _handle_ping,
    "notifications/initialized": _handle_initialized,
    "tools/list": _handle_tools_list,
    "tools/call": _handle_tools_call,
}


def _extract_safe_id(raw_payload: dict[str, Any]) -> str | int | None:
    raw_id = raw_payload.get("id")
    if isinstance(raw_id, bool):
        return None
    return raw_id if isinstance(raw_id, str | int) else None


async def _dispatch_notification(
    session: AsyncSession,
    actor: ActorContext,
    req: McpJsonRpcRequest,
) -> None:
    handler = _METHOD_HANDLERS.get(req.method)
    if handler is not None:
        await handler(session, actor, req)
    return None


def _bind_mcp_session_settings(session: AsyncSession, settings: Settings | None) -> None:
    if settings is not None:
        session.info[AUDIT_HMAC_SESSION_KEY] = settings.hostgrid_audit_hmac_key


async def dispatch_mcp_request(
    session: AsyncSession,
    *,
    actor: ActorContext,
    raw_payload: dict[str, Any],
    settings: Settings | None = None,
) -> dict[str, Any] | None:
    """Validate and execute one MCP JSON-RPC 2.0 request under service-layer RBAC."""
    _bind_mcp_session_settings(session, settings)
    is_notification = "id" not in raw_payload
    safe_id = _extract_safe_id(raw_payload)
    try:
        req = McpJsonRpcRequest.model_validate(raw_payload)
    except ValidationError as exc:
        return jsonrpc_error(safe_id, -32600, f"Invalid JSON-RPC request: {exc.errors()[0]['msg']}")

    if is_notification:
        await _dispatch_notification(session, actor, req)
        return None
    handler = _METHOD_HANDLERS.get(req.method)
    if handler is None:
        return jsonrpc_error(req.id, -32601, f"Method not found: {req.method}")
    return await handler(session, actor, req)
