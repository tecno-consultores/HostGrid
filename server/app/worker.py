# SPDX-License-Identifier: GPL-3.0-only
"""Standalone HostGrid background worker entrypoint (`python -m app.worker`)."""

from __future__ import annotations

import asyncio
import signal

from app.core.config import get_settings
from app.core.syslog_sink import configure_syslog_sink, flush_syslog_sink
from app.db.base import create_engine_and_sessionmaker
from app.services.jobs_service import run_worker_loop


async def run_standalone_worker() -> None:
    """Boot standalone PG17 SKIP LOCKED worker for webhooks, CVE rescans, and retention."""
    settings = get_settings()
    configure_syslog_sink(
        settings.hostgrid_syslog_siem_url,
        ca_cert=settings.hostgrid_syslog_ca_cert,
    )
    engine, session_factory = create_engine_and_sessionmaker(settings.database_url)
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)
    try:
        await run_worker_loop(session_factory, settings=settings, stop_event=stop_event)
    finally:
        flush_syslog_sink(timeout=2.0)
        await engine.dispose()


def main() -> None:
    """Run standalone worker until SIGINT/SIGTERM."""
    asyncio.run(run_standalone_worker())


if __name__ == "__main__":
    main()
