# SPDX-License-Identifier: GPL-3.0-only
"""Production dependency isolation & hardening cleanliness tests (QA-11X L13)."""

from __future__ import annotations

import secrets
import tomllib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app

DEV_ONLY_PACKAGES = frozenset(
    {"pytest", "pytest-asyncio", "pytest-cov", "mypy", "ruff", "mutmut"}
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


def test_production_app_hides_openapi_docs_and_rejects_unauthenticated_endpoints(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify production profile disables OpenAPI docs and enforces 401 on protected routes."""
    monkeypatch.setenv("HOSTGRID_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    monkeypatch.setenv("HOSTGRID_JWT_SECRET", secrets.token_hex(32))
    monkeypatch.setenv("HOSTGRID_METRICS_TOKEN", "")
    prod_settings = Settings()
    app = create_app(prod_settings)
    with TestClient(app) as client:
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404
        assert client.get("/metrics").status_code == 404
        resp = client.get("/api/v1/hosts")
        assert resp.status_code == 401
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("x-frame-options") == "DENY"
