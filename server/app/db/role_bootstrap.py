# SPDX-License-Identifier: GPL-3.0-only
"""Idempotent PostgreSQL 17 runtime least-privilege role provisioner (NOSUPERUSER NOBYPASSRLS)."""

from __future__ import annotations

import asyncio
import os
import re
import sys

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.db.base import create_engine_and_sessionmaker

_SAFE_ROLE_RE = re.compile(r"^[a-z][a-z0-9_]{1,62}$")
_ROLE_FLAGS = (
    "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
)


def validate_pg_role_name(role_name: str) -> str:
    """Validate PostgreSQL identifier for runtime application role."""
    cleaned = role_name.strip()
    if not _SAFE_ROLE_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid PostgreSQL runtime role identifier: {role_name!r}")
    return cleaned


def _quote_sql_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def build_role_bootstrap_statements(
    role_name: str,
    password: str,
    *,
    role_exists: bool = False,
) -> tuple[str, ...]:
    """Return ordered SQL DDL statements provisioning a NOSUPERUSER runtime role."""
    role = validate_pg_role_name(role_name)
    if "\x00" in password:
        raise ValueError("HOSTGRID_APP_DB_PASSWORD must not contain NUL bytes.")
    if len(password) < 16:
        raise ValueError("HOSTGRID_APP_DB_PASSWORD must be at least 16 characters.")
    pw_lit = _quote_sql_literal(password)
    verb = "ALTER ROLE" if role_exists else "CREATE ROLE"
    role_ddl = f"{verb} {role} WITH {_ROLE_FLAGS} PASSWORD {pw_lit}"
    return (
        role_ddl,
        f"GRANT USAGE ON SCHEMA public TO {role}",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}",
        f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}",
        f"REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs FROM {role}",
        f"GRANT SELECT, INSERT ON TABLE audit_logs TO {role}",
        f"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE alembic_version FROM {role}",
        f"REVOKE CREATE ON SCHEMA public FROM {role}",
    )


async def provision_runtime_pg_role(
    engine: AsyncEngine,
    *,
    role_name: str,
    password: str,
) -> bool:
    """Execute idempotent runtime role grants on PostgreSQL (no-op on SQLite)."""
    if engine.dialect.name != "postgresql":
        return False
    role = validate_pg_role_name(role_name)
    async with engine.begin() as conn:
        exists_row = (
            await conn.execute(
                text("SELECT 1 FROM pg_roles WHERE rolname = :rolname"),
                {"rolname": role},
            )
        ).first()
        statements = build_role_bootstrap_statements(
            role, password, role_exists=(exists_row is not None)
        )
        for stmt in statements:
            await conn.exec_driver_sql(stmt)
    return True


async def _run_from_env() -> int:
    db_url = os.environ.get("DATABASE_URL", "").strip()
    role_name = os.environ.get("HOSTGRID_APP_DB_USER", "hostgrid_app").strip()
    password = os.environ.get("HOSTGRID_APP_DB_PASSWORD", "")
    if not db_url or not password:
        print(
            "ERROR: DATABASE_URL and HOSTGRID_APP_DB_PASSWORD are required.",
            file=sys.stderr,
        )
        return 2
    engine, _ = create_engine_and_sessionmaker(db_url)
    try:
        await provision_runtime_pg_role(engine, role_name=role_name, password=password)
        return 0
    finally:
        await engine.dispose()


def main() -> None:
    """CLI entrypoint invoked by the one-shot db-migrate container."""
    raise SystemExit(asyncio.run(_run_from_env()))


if __name__ == "__main__":  # pragma: no cover
    main()
