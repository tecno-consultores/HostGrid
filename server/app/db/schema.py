# SPDX-License-Identifier: GPL-3.0-only
"""Database schema initialization helper decoupled from Base to avoid circular imports."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncEngine

from app.db import models as _models  # noqa: F401
from app.db.base import Base


async def init_schema(engine: AsyncEngine) -> None:
    """Create all tables (used for SQLite development/testing initialization)."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
