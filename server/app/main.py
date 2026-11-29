"""HostGrid Control Plane FastAPI application factory and entrypoint."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.v1 import api_v1_router
from app.core.config import Settings, get_settings
from app.core.errors import register_exception_handlers
from app.db.base import create_engine_and_sessionmaker, init_schema
from app.services.auth_service import ensure_bootstrap_admin
from app.services.eol.detector import seed_eol_catalog

_PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
_API_CSP = "default-src 'none'; frame-ancestors 'none'"


def _is_https_request(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    forwarded_proto = request.headers.get("x-forwarded-proto", "")
    first_proto = forwarded_proto.split(",", 1)[0].strip().lower()
    return first_proto == "https"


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


def _register_security_headers_middleware(app: FastAPI) -> None:
    @app.middleware("http")
    async def oshp_security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response: Response = await call_next(request)
        _apply_security_headers(request, response)
        return response


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure a HostGrid FastAPI application instance."""
    resolved_settings = settings or get_settings()
    engine, session_factory = create_engine_and_sessionmaker(resolved_settings.database_url)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        if resolved_settings.database_url.startswith("sqlite"):
            await init_schema(engine)
        async with session_factory() as session:
            await seed_eol_catalog(session)
            await session.commit()
            await ensure_bootstrap_admin(session, resolved_settings)
        yield
        await engine.dispose()

    is_prod = resolved_settings.hostgrid_env == "production"
    app = FastAPI(
        title="HostGrid Control Plane",
        version="0.1.0",
        docs_url=None if is_prod else "/docs",
        openapi_url=None if is_prod else "/openapi.json",
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.settings = resolved_settings
    app.state.engine = engine
    app.state.session_factory = session_factory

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
        ],
    )
    register_exception_handlers(app, is_production=is_prod)
    app.include_router(api_v1_router)

    @app.get("/healthz", tags=["health"])
    async def healthz(request: Request) -> JSONResponse:
        factory: async_sessionmaker[AsyncSession] = request.app.state.session_factory
        try:
            async with factory() as session:
                await session.execute(text("SELECT 1"))
            return JSONResponse(status_code=200, content={"status": "ok", "db": "connected"})
        except Exception:
            return JSONResponse(status_code=503, content={"status": "degraded", "db": "error"})

    return app


def get_asgi_app() -> FastAPI:
    """ASGI factory entrypoint for uvicorn --factory."""
    return create_app()
