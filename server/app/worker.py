# SPDX-License-Identifier: GPL-3.0-only
"""Standalone HostGrid background worker entrypoint (`python -m app.worker`)."""

from __future__ import annotations

import asyncio
import signal
import sys

from sqlalchemy import text

from app.core.config import get_settings
from app.core.observability import MetricsRegistry
from app.core.syslog_sink import configure_syslog_sink, flush_syslog_sink
from app.db.base import create_engine_and_sessionmaker
from app.services.jobs_service import run_worker_loop


async def check_worker_db_health() -> int:
    """Verify database connectivity for standalone worker container healthcheck."""
    settings = get_settings()
    engine, _ = create_engine_and_sessionmaker(settings.database_url)
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return 0
    except Exception:
        return 1
    finally:
        await engine.dispose()


async def run_standalone_worker() -> None:
    """Boot standalone PG17 SKIP LOCKED worker for webhooks, CVE rescans, and retention."""
    settings = get_settings()
    configure_syslog_sink(
        settings.hostgrid_syslog_siem_url,
        ca_cert=settings.hostgrid_syslog_ca_cert,
    )
    metrics = MetricsRegistry(multiproc_dir=settings.hostgrid_metrics_multiproc_dir)
    engine, session_factory = create_engine_and_sessionmaker(
        settings.database_url,
        audit_hmac_key=settings.hostgrid_audit_hmac_key,
    )
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)
    try:
        await run_worker_loop(
            session_factory,
            settings=settings,
            stop_event=stop_event,
            metrics=metrics,
            mode="standalone",
        )
    finally:
        await asyncio.to_thread(flush_syslog_sink, 2.0)
        metrics.cleanup_worker_file()
        await engine.dispose()


def main(argv: list[str] | None = None) -> None:
    """Run standalone worker until SIGINT/SIGTERM, or execute DB healthcheck."""
    args = sys.argv[1:] if argv is None else argv
    if args == ["--healthcheck"]:
        raise SystemExit(asyncio.run(check_worker_db_health()))
    asyncio.run(run_standalone_worker())


if __name__ == "__main__":
    main()
