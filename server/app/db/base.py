"""Async SQLAlchemy 2.0 base class and session lifecycle helpers."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

AUDIT_HMAC_SESSION_KEY = "hostgrid_audit_hmac_key"


class Base(DeclarativeBase):
    """Declarative base for all HostGrid ORM models."""


def _enable_sqlite_foreign_keys(dbapi_connection: Any, _connection_record: Any) -> None:
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
    finally:
        cursor.close()


def _build_session_class(audit_hmac_key: str | None) -> type[AsyncSession]:
    if audit_hmac_key is None:
        return AsyncSession

    class _BoundAsyncSession(AsyncSession):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.info[AUDIT_HMAC_SESSION_KEY] = audit_hmac_key

    return _BoundAsyncSession


def create_engine_and_sessionmaker(
    database_url: str,
    *,
    audit_hmac_key: str | None = None,
) -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    """Build an async SQLAlchemy engine and session factory for PG or SQLite."""
    connect_args: dict[str, Any] = {}
    if database_url.startswith("postgresql"):
        connect_args["command_timeout"] = 30
    engine = create_async_engine(
        database_url,
        pool_pre_ping=True,
        connect_args=connect_args,
    )
    if database_url.startswith("sqlite"):
        event.listen(engine.sync_engine, "connect", _enable_sqlite_foreign_keys)
    session_factory = async_sessionmaker(
        bind=engine,
        class_=_build_session_class(audit_hmac_key),
        expire_on_commit=False,
        autoflush=False,
    )
    return engine, session_factory


async def yield_session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """Yield a managed AsyncSession."""
    async with session_factory() as session:
        yield session
