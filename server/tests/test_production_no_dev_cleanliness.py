# SPDX-License-Identifier: GPL-3.0-only
"""Production dependency isolation & hardening cleanliness tests (QA-11X L13)."""

from __future__ import annotations

import base64
import json
import secrets
import tomllib
from pathlib import Path

import httpx
import pytest

from app.core.config import Settings
from app.main import create_app

DEV_ONLY_PACKAGES = frozenset(
    {"pytest", "pytest-asyncio", "pytest-cov", "mypy", "ruff", "mutmut", "hypothesis"}
)


def test_pyproject_production_dependencies_exclude_dev_packages() -> None:
    """Ensure runtime dependencies in pyproject.toml never bundle test/lint dev packages."""
    pyproject_path = Path(__file__).resolve().parents[1] / "pyproject.toml"
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    runtime_deps: list[str] = data["project"]["dependencies"]
    normalized = {
        dep.split("[")[0].split(">")[0].split("=")[0].split("<")[0].strip().lower()
        for dep in runtime_deps
    }
    assert normalized.isdisjoint(DEV_ONLY_PACKAGES)


def test_uv_lock_project_version_matches_pyproject() -> None:
    """M-04: Ensure uv.lock hostgrid-server package version stays synced with pyproject.toml."""
    server_root = Path(__file__).resolve().parents[1]
    pyproject = tomllib.loads((server_root / "pyproject.toml").read_text(encoding="utf-8"))
    uv_lock = tomllib.loads((server_root / "uv.lock").read_text(encoding="utf-8"))
    expected_version = str(pyproject["project"]["version"])
    project_name = str(pyproject["project"]["name"])
    locked_versions = [
        str(pkg.get("version", ""))
        for pkg in uv_lock.get("package", [])
        if isinstance(pkg, dict) and pkg.get("name") == project_name
    ]
    assert locked_versions == [expected_version]


async def test_production_app_hides_openapi_docs_and_rejects_unauthenticated_endpoints(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify production profile disables OpenAPI docs and enforces 401 on protected routes."""
    valid_keyring = json.dumps({"k1": base64.b64encode(secrets.token_bytes(32)).decode("ascii")})
    monkeypatch.setenv("HOSTGRID_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@127.0.0.1:5432/hostgrid_unused")
    monkeypatch.setenv("HOSTGRID_JWT_SECRET", secrets.token_hex(32))
    monkeypatch.setenv("HOSTGRID_AUDIT_HMAC_KEY", secrets.token_hex(32))
    monkeypatch.setenv("HOSTGRID_VAULT_KEYRING_JSON", valid_keyring)
    monkeypatch.setenv("HOSTGRID_METRICS_TOKEN", "")
    prod_settings = Settings()
    app = create_app(prod_settings)
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            assert (await client.get("/docs")).status_code == 404
            assert (await client.get("/openapi.json")).status_code == 404
            assert (await client.get("/metrics")).status_code == 404
            resp = await client.get("/api/v1/hosts")
            assert resp.status_code == 401
            assert resp.headers.get("x-content-type-options") == "nosniff"
            assert resp.headers.get("x-frame-options") == "DENY"
    finally:
        await app.state.engine.dispose()
