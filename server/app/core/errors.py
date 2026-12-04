"""RFC 9457 Problem Details error model and FastAPI exception handlers."""

from __future__ import annotations

import logging
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.syslog_sink import emit_syslog_event

PROBLEM_MEDIA_TYPE = "application/problem+json"
_ERROR_LOGGER = logging.getLogger("hostgrid.error")


class DomainError(Exception):
    """Structured domain error rendered as RFC 9457 Problem Details."""

    def __init__(
        self,
        status_code: int,
        title: str,
        detail: str,
        error_type: str = "about:blank",
    ) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.title = title
        self.detail = detail
        self.error_type = error_type


def _resolve_trace_id(request: Request) -> str:
    req_id = getattr(request.state, "request_id", None)
    if isinstance(req_id, str) and req_id:
        return req_id
    return str(uuid4())


def build_problem_response(
    *,
    status_code: int,
    title: str,
    detail: str,
    instance: str,
    error_type: str = "about:blank",
    trace_id: str | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """Create a JSONResponse conforming to RFC 9457."""
    return JSONResponse(
        status_code=status_code,
        media_type=PROBLEM_MEDIA_TYPE,
        headers=headers,
        content={
            "type": error_type,
            "title": title,
            "status": status_code,
            "detail": detail,
            "instance": instance,
            "trace_id": trace_id or str(uuid4()),
        },
    )


def register_exception_handlers(app: FastAPI, is_production: bool) -> None:
    """Attach RFC 9457 handlers for domain, HTTP, validation, and unexpected errors."""

    @app.exception_handler(DomainError)
    async def handle_domain_error(request: Request, exc: DomainError) -> JSONResponse:
        return build_problem_response(
            status_code=exc.status_code,
            title=exc.title,
            detail=exc.detail,
            instance=str(request.url.path),
            error_type=exc.error_type,
            trace_id=_resolve_trace_id(request),
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        request: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        detail_str = str(exc.detail) if exc.detail else f"HTTP {exc.status_code}"
        title = "Not Found" if exc.status_code == 404 else f"HTTP {exc.status_code}"
        hdrs = dict(exc.headers) if exc.headers else None
        return build_problem_response(
            status_code=exc.status_code,
            title=title,
            detail=detail_str,
            instance=str(request.url.path),
            error_type=f"urn:hostgrid:error:http_{exc.status_code}",
            trace_id=_resolve_trace_id(request),
            headers=hdrs,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        detail = (
            "Request payload validation failed."
            if is_production
            else f"Validation error: {exc.errors()}"
        )
        return build_problem_response(
            status_code=422,
            title="Unprocessable Entity",
            detail=detail,
            instance=str(request.url.path),
            error_type="urn:hostgrid:error:validation",
            trace_id=_resolve_trace_id(request),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        trace_id = _resolve_trace_id(request)
        _ERROR_LOGGER.exception(
            "unhandled_server_exception path=%s trace_id=%s",
            request.url.path,
            trace_id,
            exc_info=exc,
        )
        emit_syslog_event(
            severity=3,
            msgid="server.unhandled_500",
            message=f"path={request.url.path} trace_id={trace_id} error={type(exc).__name__}",
        )
        detail = (
            "An internal error occurred while processing the request."
            if is_production
            else f"Unhandled error: {exc}"
        )
        return build_problem_response(
            status_code=500,
            title="Internal Server Error",
            detail=detail,
            instance=str(request.url.path),
            error_type="urn:hostgrid:error:internal",
            trace_id=trace_id,
        )
