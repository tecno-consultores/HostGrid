# SPDX-License-Identifier: GPL-3.0-only
"""PostgreSQL-backed sliding-window rate limiter for multi-worker/HA deployments."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select, text
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.security import utc_now
from app.db.models import RateLimitHit


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


async def _acquire_bucket_lock(session: AsyncSession, bucket_key: str) -> None:
    if session.get_bind().dialect.name == "postgresql":
        await session.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:key))"),
            {"key": f"hostgrid_rl:{bucket_key}"},
        )


class PostgresRateLimiter:
    """Shared atomic sliding-window rate limiter backed by PostgreSQL UNLOGGED table."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        max_requests: int = 20,
        window_seconds: int = 60,
        now_fn: Callable[[], datetime] = utc_now,
    ) -> None:
        self._session_factory = session_factory
        self._max_requests = max(1, max_requests)
        self._window_seconds = max(1, window_seconds)
        self._now_fn = now_fn

    async def check(self, key: str) -> tuple[bool, int]:
        """Record hit if within shared budget; return (allowed, retry_after_seconds)."""
        bucket_key = key.strip()[:128] or "unknown"
        now = self._now_fn()
        cutoff = now - timedelta(seconds=self._window_seconds)
        async with self._session_factory() as session:
            await _acquire_bucket_lock(session, bucket_key)
            await session.execute(
                delete(RateLimitHit).where(
                    RateLimitHit.bucket_key == bucket_key,
                    RateLimitHit.hit_at <= cutoff,
                )
            )
            active = (
                await session.execute(
                    select(RateLimitHit.hit_at)
                    .where(RateLimitHit.bucket_key == bucket_key)
                    .order_by(RateLimitHit.hit_at.asc())
                )
            ).scalars().all()
            if len(active) >= self._max_requests:
                oldest = _as_utc(active[0])
                expires_at = oldest + timedelta(seconds=self._window_seconds)
                retry_sec = int((expires_at - now).total_seconds()) + 1
                await session.commit()
                return False, max(1, retry_sec)
            session.add(RateLimitHit(bucket_key=bucket_key, hit_at=now))
            await session.commit()
            return True, 0


async def prune_stale_rate_limit_hits(
    session: AsyncSession,
    *,
    now: datetime,
    older_than_seconds: int = 3600,
) -> int:
    """Remove expired rate_limit_hits across inactive buckets."""
    cutoff = now - timedelta(seconds=max(60, older_than_seconds))
    res = await session.execute(delete(RateLimitHit).where(RateLimitHit.hit_at < cutoff))
    return int(res.rowcount or 0) if isinstance(res, CursorResult) else 0
