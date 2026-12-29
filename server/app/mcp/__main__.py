"""Stdio MCP transport entrypoint enforcing JWT auth and TTY non-hang guard."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from collections.abc import Sequence
from typing import Any, TextIO

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.core.config import Settings, get_settings
from app.core.errors import DomainError
from app.db.base import create_engine_and_sessionmaker
from app.mcp.dispatcher import dispatch_mcp_request, jsonrpc_error
from app.services.auth_service import resolve_user_from_jwt


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.mcp",
        description="HostGrid authenticated stdio MCP JSON-RPC 2.0 server.",
    )
    parser.add_argument(
        "--stdio",
        action="store_true",
        help="Run JSON-RPC 2.0 loop over stdin/stdout (requires HOSTGRID_MCP_TOKEN env var).",
    )
    return parser


async def _process_rpc_line(
    line: str,
    *,
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
    token: str,
) -> dict[str, Any] | None:
    try:
        raw_obj = json.loads(line)
    except json.JSONDecodeError:
        return jsonrpc_error(None, -32700, "Parse error: invalid JSON.")
    if not isinstance(raw_obj, dict):
        return jsonrpc_error(None, -32600, "Invalid Request: expected JSON object.")
    async with session_factory() as session:
        _, actor = await resolve_user_from_jwt(token, session, settings)
        return await dispatch_mcp_request(
            session,
            actor=actor,
            raw_payload=raw_obj,
            settings=settings,
        )


async def _handle_stream_line(
    raw_line: str,
    *,
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
    token: str,
    stdout: TextIO,
) -> None:
    stripped = raw_line.strip()
    if not stripped:
        return
    reply = await _process_rpc_line(
        stripped,
        session_factory=session_factory,
        settings=settings,
        token=token,
    )
    if reply is not None:
        stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
        stdout.flush()


async def run_stdio_session(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
    token: str,
    stdin: TextIO,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    """Validate token and serve newline-delimited JSON-RPC 2.0 messages until EOF."""
    try:
        async with session_factory() as session:
            await resolve_user_from_jwt(token, session, settings)
        for raw_line in stdin:
            await _handle_stream_line(
                raw_line,
                session_factory=session_factory,
                settings=settings,
                token=token,
                stdout=stdout,
            )
    except DomainError as exc:
        stderr.write(f"Authentication failed: {exc.detail}\n")
        return 1
    return 0


async def _run_with_engine(
    *,
    settings: Settings,
    token: str,
    stdin: TextIO,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    engine: AsyncEngine
    engine, factory = create_engine_and_sessionmaker(
        settings.database_url,
        audit_hmac_key=settings.hostgrid_audit_hmac_key,
    )
    try:
        return await run_stdio_session(
            session_factory=factory,
            settings=settings,
            token=token,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
        )
    finally:
        await engine.dispose()


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    settings: Settings | None = None,
) -> int:
    """CLI entrypoint for HostGrid MCP stdio server."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    err_stream = stderr or sys.stderr
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 0

    if not args.stdio and in_stream.isatty():
        parser.print_help(out_stream)
        return 0

    token = os.environ.get("HOSTGRID_MCP_TOKEN", "").strip()
    if not token:
        err_stream.write("HOSTGRID_MCP_TOKEN environment variable is required.\n")
        return 1

    resolved = settings or get_settings()
    return asyncio.run(
        _run_with_engine(
            settings=resolved,
            token=token,
            stdin=in_stream,
            stdout=out_stream,
            stderr=err_stream,
        )
    )


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
