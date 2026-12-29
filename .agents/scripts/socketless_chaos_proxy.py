#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Non-root Socketless TCP/HTTP Chaos Proxy (Rule Zero — zero /var/run/docker.sock)."""

from __future__ import annotations

import asyncio
import os
import random
import signal
import sys


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    return max(minimum, int(raw))


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    return min(1.0, max(0.0, float(raw)))


async def _maybe_inject_delay(
    rng: random.Random, delay_ms: int, jitter_ms: int
) -> None:
    if delay_ms <= 0 and jitter_ms <= 0:
        return
    extra = rng.randint(0, jitter_ms) if jitter_ms > 0 else 0
    await asyncio.sleep((delay_ms + extra) / 1000.0)


def _half_close_writer(writer: asyncio.StreamWriter) -> None:
    if writer.is_closing():
        return
    if writer.can_write_eof():
        writer.write_eof()
    else:
        writer.close()


async def _pipe_stream(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    rng: random.Random,
    delay_ms: int,
    jitter_ms: int,
    drop_rate: float,
) -> None:
    try:
        while chunk := await reader.read(16_384):
            if drop_rate > 0.0 and rng.random() < drop_rate:
                break
            await _maybe_inject_delay(rng, delay_ms, jitter_ms)
            writer.write(chunk)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
        return
    finally:
        _half_close_writer(writer)


async def _handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    upstream_host: str,
    upstream_port: int,
    rng: random.Random,
    delay_ms: int,
    jitter_ms: int,
    drop_rate: float,
) -> None:
    try:
        up_reader, up_writer = await asyncio.open_connection(
            upstream_host, upstream_port
        )
    except OSError:
        client_writer.close()
        return
    try:
        t1 = asyncio.create_task(
            _pipe_stream(client_reader, up_writer, rng, delay_ms, jitter_ms, drop_rate)
        )
        t2 = asyncio.create_task(
            _pipe_stream(up_reader, client_writer, rng, delay_ms, jitter_ms, 0.0)
        )
        await asyncio.gather(t1, t2, return_exceptions=True)
    finally:
        for w in (up_writer, client_writer):
            if not w.is_closing():
                w.close()


async def _serve() -> int:
    listen_host = os.environ.get("CHAOS_LISTEN_HOST", "0.0.0.0")  # nosec B104
    listen_port = _env_int("CHAOS_LISTEN_PORT", 18000, minimum=1024)
    upstream_host = os.environ.get("CHAOS_UPSTREAM_HOST", "api")
    upstream_port = _env_int("CHAOS_UPSTREAM_PORT", 8000, minimum=1)
    delay_ms = _env_int("CHAOS_DELAY_MS", 250)
    jitter_ms = _env_int("CHAOS_JITTER_MS", 50)
    drop_rate = _env_float("CHAOS_DROP_RATE", 0.0)
    seed = _env_int("CHAOS_SEED", 11)
    duration_sec = _env_int("CHAOS_DURATION_SEC", 0)
    rng = random.Random(seed)  # nosec B311

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    server = await asyncio.start_server(
        lambda r, w: _handle_client(
            r, w, upstream_host, upstream_port, rng, delay_ms, jitter_ms, drop_rate
        ),
        listen_host,
        listen_port,
    )
    async with server:
        if duration_sec > 0:
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=duration_sec)
            except TimeoutError:
                pass
        else:
            await stop_event.wait()
    return 0


def main() -> int:
    """Run deterministic socketless TCP/HTTP chaos proxy."""
    return asyncio.run(_serve())


if __name__ == "__main__":
    sys.exit(main())
