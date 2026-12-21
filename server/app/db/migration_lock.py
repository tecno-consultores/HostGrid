# SPDX-License-Identifier: GPL-3.0-only
"""PostgreSQL session-level advisory lock helpers for serialized Alembic migrations."""

from __future__ import annotations

from collections.abc import Callable

from sqlalchemy import text
from sqlalchemy.engine import Connection

ALEMBIC_PG_LOCK_KEY = "hostgrid_alembic_migrate"


def acquire_pg_migration_lock(connection: Connection) -> None:
    """Acquire and commit session-level pg_advisory_lock on PostgreSQL connections."""
    if connection.dialect.name != "postgresql":
        return
    connection.execute(
        text("SELECT pg_advisory_lock(hashtext(:key))"),
        {"key": ALEMBIC_PG_LOCK_KEY},
    )
    connection.commit()


def release_pg_migration_lock(connection: Connection) -> None:
    """Rollback any aborted transaction and release session-level pg_advisory_lock."""
    if connection.dialect.name != "postgresql":
        return
    if connection.in_transaction():
        connection.rollback()
    connection.execute(
        text("SELECT pg_advisory_unlock(hashtext(:key))"),
        {"key": ALEMBIC_PG_LOCK_KEY},
    )
    connection.commit()


def run_with_pg_migration_lock(
    connection: Connection,
    callback: Callable[[], None],
) -> None:
    """Execute migration callback while holding PostgreSQL migration advisory lock."""
    acquire_pg_migration_lock(connection)
    try:
        callback()
    finally:
        release_pg_migration_lock(connection)
