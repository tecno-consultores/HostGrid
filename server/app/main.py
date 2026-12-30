"""HostGrid Control Plane FastAPI application factory and entrypoint."""

from __future__ import annotations

import asyncio
import hmac
import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.v1 import api_v1_router
from app.core.config import Settings, get_settings
from app.core.errors import DomainError, build_problem_response, register_exception_handlers
from app.core.observability import JsonLogFormatter, MetricsRegistry, resolve_request_id
from app.core.rate_limit import (
    SlidingWindowRateLimiter,
    extract_client_ip,
    is_trusted_proxy_peer,
)
from app.core.syslog_sink import configure_syslog_sink, flush_syslog_sink
from app.db.base import create_engine_and_sessionmaker
from app.db.schema import init_schema
from app.services.auth_service import ensure_bootstrap_admin
from app.services.eol.detector import seed_eol_catalog
from app.services.jobs_service import run_worker_loop
from app.services.ops_service import collect_db_metrics_gauges
from app.services.rate_limit_store import PostgresRateLimiter

_PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
_API_CSP = "default-src 'none'; frame-ancestors 'none'"
_RATE_LIMITED_PATHS = frozenset({
    "/api/v1/auth/login",
    "/api/v1/auth/refresh",
    "/api/v1/auth/mfa/verify",
    "/api/v1/auth/mfa/enroll",
    "/api/v1/auth/mfa/confirm",
    "/api/v1/auth/mfa/disable",
    "/api/v1/auth/mfa/recovery-codes/regenerate",
    "/api/v1/auth/change-password",
    "/api/v1/enrollments/register",
})
_ACCESS_LOGGER = logging.getLogger("hostgrid.access")


def _configure_structured_logging() -> None:
    if not _ACCESS_LOGGER.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLogFormatter())
        _ACCESS_LOGGER.addHandler(handler)
    _ACCESS_LOGGER.setLevel(logging.INFO)
    _ACCESS_LOGGER.propagate = False


def _is_https_request(request: Request, settings: Settings | None = None) -> bool:
    if request.url.scheme == "https":
        return True
    resolved = settings or getattr(request.app.state, "settings", None)
    if resolved is None or not resolved.hostgrid_trust_proxy_headers:
        return False
    peer_ip = request.client.host if request.client is not None else ""
    if not is_trusted_proxy_peer(peer_ip, resolved.trusted_proxy_networks):
        return False
    forwarded_proto = request.headers.get("x-forwarded-proto", "")
    last_proto = forwarded_proto.rsplit(",", 1)[-1].strip().lower()
    return last_proto == "https"


def _apply_security_headers(request: Request, response: Response) -> None:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", _PERMISSIONS_POLICY)
    if not request.url.path.startswith(("/docs", "/openapi.json")):
        response.headers.setdefault("Content-Security-Policy", _API_CSP)
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("Pragma", "no-cache")
    if _is_https_request(request):
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )


async def _check_auth_rate_limit(
    request: Request,
    client_ip: str,
    request_id: str,
) -> JSONResponse | None:
    if request.method.upper() != "POST" or request.url.path not in _RATE_LIMITED_PATHS:
        return None
    limiter: SlidingWindowRateLimiter | PostgresRateLimiter = request.app.state.rate_limiter
    key = f"{client_ip}:{request.url.path}"
    if isinstance(limiter, PostgresRateLimiter):
        allowed, retry_after = await limiter.check(key)
    else:
        allowed, retry_after = limiter.check(key)
    if allowed:
        return None
    metrics: MetricsRegistry = request.app.state.metrics
    metrics.inc_rate_limited()
    resp = build_problem_response(
        status_code=429,
        title="Too Many Requests",
        detail="Authentication rate limit exceeded. Retry later.",
        instance=str(request.url.path),
        error_type="urn:hostgrid:error:rate_limited",
        trace_id=request_id,
    )
    resp.headers["Retry-After"] = str(retry_after)
    return resp


def _resolve_metric_path(request: Request) -> str:
    route = request.scope.get("route")
    template = getattr(route, "path", None)
    if isinstance(template, str) and template:
        return template
    return "__unmatched__"


def _record_access_event(
    request: Request,
    *,
    request_id: str,
    client_ip: str,
    status_code: int,
    started_at: float,
) -> None:
    elapsed_sec = max(0.0, time.monotonic() - started_at)
    metrics: MetricsRegistry = request.app.state.metrics
    metrics.record_request(
        method=request.method,
        path=_resolve_metric_path(request),
        status_code=status_code,
        duration_seconds=elapsed_sec,
    )
    _ACCESS_LOGGER.info(
        "http_request",
        extra={
            "request_id": request_id,
            "method": request.method,
            "path": request.url.path,
            "status_code": status_code,
            "duration_ms": round(elapsed_sec * 1000.0, 2),
            "client_ip": client_ip,
        },
    )


def _register_observability_middleware(app: FastAPI) -> None:
    @app.middleware("http")
    async def observability_and_rate_limit(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        started_at = time.monotonic()
        request_id = resolve_request_id(request.headers.get("x-request-id"))
        request.state.request_id = request_id
        settings: Settings = request.app.state.settings
        client_ip = extract_client_ip(
            request,
            trust_proxy_headers=settings.hostgrid_trust_proxy_headers,
            trusted_proxy_cidrs=settings.trusted_proxy_networks,
        )
        blocked = await _check_auth_rate_limit(request, client_ip, request_id)
        response = blocked if blocked is not None else await call_next(request)
        response.headers.setdefault("X-Request-ID", request_id)
        _record_access_event(
            request,
            request_id=request_id,
            client_ip=client_ip,
            status_code=response.status_code,
            started_at=started_at,
        )
        return response


def _register_security_headers_middleware(app: FastAPI) -> None:
    @app.middleware("http")
    async def oshp_security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response: Response = await call_next(request)
        _apply_security_headers(request, response)
        return response


def _authorize_metrics_scrape(request: Request, settings: Settings) -> None:
    expected_secret = settings.hostgrid_metrics_token.strip()
    if not expected_secret:
        raise DomainError(
            status_code=404,
            title="Not Found",
            detail="Prometheus metrics endpoint is disabled.",
            error_type="urn:hostgrid:error:not_found",
        )
    auth_header = request.headers.get("authorization", "")
    expected_header = f"Bearer {expected_secret}"
    if not hmac.compare_digest(auth_header, expected_header):
        raise DomainError(
            status_code=401,
            title="Unauthorized",
            detail="Invalid metrics bearer token.",
            error_type="urn:hostgrid:error:auth",
        )


def _register_system_routes(app: FastAPI, resolved_settings: Settings) -> None:
    @app.get("/healthz", tags=["health"])
    async def healthz(request: Request) -> JSONResponse:
        factory: async_sessionmaker[AsyncSession] = request.app.state.session_factory
        try:
            async with factory() as session:
                await session.execute(text("SELECT 1"))
            return JSONResponse(status_code=200, content={"status": "ok", "db": "connected"})
        except Exception:
            return JSONResponse(status_code=503, content={"status": "degraded", "db": "error"})

    @app.get("/metrics", tags=["ops"], include_in_schema=False)
    async def prometheus_metrics(request: Request) -> PlainTextResponse:
        _authorize_metrics_scrape(request, resolved_settings)
        factory: async_sessionmaker[AsyncSession] = request.app.state.session_factory
        async with factory() as session:
            gauges = await collect_db_metrics_gauges(session)
        body = request.app.state.metrics.render_prometheus(gauges)
        return PlainTextResponse(
            content=body,
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )


def _build_rate_limiter(
    settings: Settings,
    session_factory: async_sessionmaker[AsyncSession],
) -> SlidingWindowRateLimiter | PostgresRateLimiter:
    if settings.hostgrid_rate_limit_backend == "postgres":
        return PostgresRateLimiter(
            session_factory,
            max_requests=settings.hostgrid_auth_rate_limit_per_min,
        )
    return SlidingWindowRateLimiter(max_requests=settings.hostgrid_auth_rate_limit_per_min)


async def _bootstrap_startup_state(
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    """Serialize initial EOL seeding and bootstrap admin creation across multi-worker startups."""
    async with session_factory() as session:
        if session.get_bind().dialect.name == "postgresql":
            await session.execute(
                text("SELECT pg_advisory_xact_lock(hashtext('hostgrid_app_bootstrap'))")
            )
        await seed_eol_catalog(session)
        await ensure_bootstrap_admin(session, settings)
        await session.commit()


_EMBEDDED_WORKER_SHUTDOWN_TIMEOUT_SEC = 5.0


def _log_embedded_worker_exit(task: asyncio.Task[None]) -> None:
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        _ACCESS_LOGGER.error("embedded_worker_crashed: %s", exc, exc_info=exc)


async def _stop_embedded_worker(
    worker_task: asyncio.Task[None] | None,
    stop_event: asyncio.Event,
) -> None:
    stop_event.set()
    if worker_task is None:
        return
    try:
        await asyncio.wait_for(
            asyncio.shield(worker_task),
            timeout=_EMBEDDED_WORKER_SHUTDOWN_TIMEOUT_SEC,
        )
    except (TimeoutError, asyncio.CancelledError):
        worker_task.cancel()
        with suppress(asyncio.CancelledError):
            await worker_task


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure a HostGrid FastAPI application instance."""
    resolved_settings = settings or get_settings()
    _configure_structured_logging()
    configure_syslog_sink(
        resolved_settings.hostgrid_syslog_siem_url,
        ca_cert=resolved_settings.hostgrid_syslog_ca_cert,
    )
    engine, session_factory = create_engine_and_sessionmaker(
        resolved_settings.database_url,
        audit_hmac_key=resolved_settings.hostgrid_audit_hmac_key,
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        if resolved_settings.database_url.startswith("sqlite"):
            await init_schema(engine)
        await _bootstrap_startup_state(session_factory, resolved_settings)
        stop_event = asyncio.Event()
        worker_task: asyncio.Task[None] | None = None
        if (
            resolved_settings.hostgrid_enable_embedded_worker
            and resolved_settings.hostgrid_env != "testing"
        ):
            worker_task = asyncio.create_task(
                run_worker_loop(
                    session_factory,
                    settings=resolved_settings,
                    stop_event=stop_event,
                    metrics=application.state.metrics,
                    mode="embedded",
                )
            )
            worker_task.add_done_callback(_log_embedded_worker_exit)
        try:
            yield
        finally:
            await _stop_embedded_worker(worker_task, stop_event)
            await asyncio.to_thread(flush_syslog_sink, 2.0)
            application.state.metrics.cleanup_worker_file()
            await engine.dispose()

    is_prod = resolved_settings.hostgrid_env == "production"
    app = FastAPI(
        title="HostGrid Control Plane",
        version="0.3.2",
        docs_url=None if is_prod else "/docs",
        openapi_url=None if is_prod else "/openapi.json",
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.settings = resolved_settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.rate_limiter = _build_rate_limiter(resolved_settings, session_factory)
    app.state.metrics = MetricsRegistry(
        multiproc_dir=resolved_settings.hostgrid_metrics_multiproc_dir
    )
    app.state.webhook_transport = None

    _register_observability_middleware(app)
    _register_security_headers_middleware(app)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Idempotency-Key",
            "X-HostGrid-StepUp-Code",
            "X-Request-ID",
        ],
        expose_headers=["X-Request-ID"],
    )
    register_exception_handlers(app, is_production=is_prod)
    app.include_router(api_v1_router)
    _register_system_routes(app, resolved_settings)

    return app


def get_asgi_app() -> FastAPI:
    """ASGI factory entrypoint for uvicorn --factory."""
    return create_app()
