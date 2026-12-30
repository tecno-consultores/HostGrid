# SPDX-License-Identifier: GPL-3.0-only
"""Phase 3 tests: PG rate limiter, multi-worker metrics, Alembic PG lock, and worker healthcheck."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import secrets
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.observability import MetricsRegistry, _is_pid_alive, _merge_worker_payload
from app.db.base import create_engine_and_sessionmaker
from app.db.migration_lock import run_with_pg_migration_lock
from app.db.models import RateLimitHit
from app.db.schema import init_schema
from app.main import _bootstrap_startup_state, create_app
from app.services.rate_limit_store import (
    PostgresRateLimiter,
    _acquire_bucket_lock,
    prune_stale_rate_limit_hits,
)
from app.worker import check_worker_db_health
from app.worker import main as worker_main


class _FakeAlembicConn:
    def __init__(self, dialect_name: str, *, in_tx: bool = False) -> None:
        self.dialect = SimpleNamespace(name=dialect_name)
        self._in_tx = in_tx
        self.commits = 0
        self.rollbacks = 0
        self.executed_sql: list[str] = []

    def execute(self, stmt: object, _params: object = None) -> None:
        self.executed_sql.append(str(stmt))

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1

    def in_transaction(self) -> bool:
        return self._in_tx


class _FakeClock:
    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now


@pytest.mark.asyncio
async def test_postgres_rate_limiter_sliding_window_and_prune(tmp_path: Path) -> None:
    """Verify PostgresRateLimiter enforces sliding window, retry_after, and stale hit pruning."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'rl.db'}"
    engine, session_factory = create_engine_and_sessionmaker(db_url)
    await init_schema(engine)
    clock = _FakeClock(datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC))
    limiter = PostgresRateLimiter(
        session_factory,
        max_requests=2,
        window_seconds=60,
        now_fn=clock,
    )
    try:
        assert await limiter.check("10.0.0.1:/api/v1/auth/login") == (True, 0)
        clock.now += timedelta(seconds=10)
        assert await limiter.check("10.0.0.1:/api/v1/auth/login") == (True, 0)
        clock.now += timedelta(seconds=5)
        allowed, retry_after = await limiter.check("10.0.0.1:/api/v1/auth/login")
        assert allowed is False
        assert 45 <= retry_after <= 47

        # Advance past window so oldest hit expires
        clock.now += timedelta(seconds=50)
        assert await limiter.check("10.0.0.1:/api/v1/auth/login") == (True, 0)

        # Prune hits older than 3600s
        async with session_factory() as session:
            deleted = await prune_stale_rate_limit_hits(
                session,
                now=clock.now + timedelta(seconds=4000),
                older_than_seconds=3600,
            )
            await session.commit()
            remaining = (await session.execute(select(RateLimitHit))).scalars().all()
        assert deleted >= 2
        assert remaining == []
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_postgres_rate_limiter_asgi_integration(tmp_path: Path) -> None:
    """Verify FastAPI app enforces 429 + Retry-After when HOSTGRID_RATE_LIMIT_BACKEND=postgres."""
    settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'rl_asgi.db'}",
        HOSTGRID_AUTH_RATE_LIMIT_PER_MIN=2,
        HOSTGRID_RATE_LIMIT_BACKEND="postgres",
        HOSTGRID_BUNDLES_DIR=str(tmp_path / "bundles"),
        HOSTGRID_CVE_CACHE_DIR=str(tmp_path / "cve"),
    )
    app = create_app(settings)
    await init_schema(app.state.engine)
    try:
        transport = httpx.ASGITransport(app=app)
        fake_pw = f"fake-rl-pass-{secrets.token_hex(6)}"
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            for _ in range(2):
                resp = await client.post(
                    "/api/v1/auth/login",
                    json={"username": "nobody", "password": fake_pw},
                )
                assert resp.status_code == 401
            blocked = await client.post(
                "/api/v1/auth/login",
                json={"username": "nobody", "password": fake_pw},
            )
            assert blocked.status_code == 429
            assert int(blocked.headers["Retry-After"]) >= 1
    finally:
        await app.state.engine.dispose()


def test_metrics_registry_multiproc_aggregation_dead_pid_and_cleanup(tmp_path: Path) -> None:
    """Verify multi-worker Prometheus aggregation sums live workers and prunes dead PIDs."""
    reg = MetricsRegistry(multiproc_dir=str(tmp_path))
    reg.record_request(method="GET", path="/api/v1/hosts", status_code=200, duration_seconds=0.12)
    reg.inc_rate_limited()
    reg.inc_webhook_delivery("delivered")

    # Simulate sibling live worker (parent PID is guaranteed alive)
    sibling_pid = os.getppid() if os.getppid() != os.getpid() else os.getpid() + 1
    if sibling_pid != os.getpid():
        sibling_file = tmp_path / f"worker-{sibling_pid}.json"
        sibling_file.write_text(
            json.dumps({
                "http_requests": [["GET", "/api/v1/hosts", 200, 4]],
                "duration_sum": [["GET", "/api/v1/hosts", 0.5]],
                "duration_count": [["GET", "/api/v1/hosts", 4]],
                "rate_limited_total": 3,
                "webhook_deliveries": {"delivered": 2, "failed": 1},
                "syslog_dropped_total": 5,
            }),
            encoding="utf-8",
        )

    # Simulate dead worker file and corrupted non-worker/bad-json file
    dead_file = tmp_path / "worker-99999999.json"
    dead_file.write_text("{}", encoding="utf-8")
    (tmp_path / "worker-notapid.json").write_text("{}", encoding="utf-8")

    output = reg.render_prometheus({"hostgrid_hosts_total": 7})
    assert not dead_file.exists()
    assert 'hostgrid_hosts_total 7' in output
    if sibling_pid != os.getpid():
        expected_req = (
            'hostgrid_http_requests_total{method="GET",path="/api/v1/hosts",status="200"} 5'
        )
        assert expected_req in output
        assert "hostgrid_auth_rate_limited_total 4" in output
        assert 'hostgrid_webhook_deliveries_total{status="delivered"} 3' in output
        assert 'hostgrid_webhook_deliveries_total{status="failed"} 1' in output

    own_file = tmp_path / f"worker-{os.getpid()}.json"
    assert own_file.exists()
    reg.cleanup_worker_file()
    assert not own_file.exists()


def test_merge_worker_payload_tolerates_malformed_fields() -> None:
    """Verify malformed multiproc JSON fields are ignored without raising."""
    reqs: dict[tuple[str, str, int], int] = {}
    dur_sum: dict[tuple[str, str], float] = {}
    dur_count: dict[tuple[str, str], int] = {}
    deliveries: dict[str, int] = {}
    rl, sd = _merge_worker_payload(
        {
            "http_requests": "bad",
            "duration_sum": "not-a-list",
            "duration_count": None,
            "webhook_deliveries": ["not-a-dict"],
            "rate_limited_total": None,
            "syslog_dropped_total": "7",
        },
        reqs,
        dur_sum,
        dur_count,
        deliveries,
    )
    assert reqs == {}
    assert dur_sum == {}
    assert dur_count == {}
    assert deliveries == {}
    assert rl == 0
    assert sd == 7


def test_observability_edge_branches_and_error_resilience(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Cover PID liveness, OSError resilience, invalid JSON, and no-multiproc fallbacks."""
    assert _is_pid_alive(0) is False

    def _raise_perm(_pid: int, _sig: int) -> None:
        raise PermissionError("not owner")

    monkeypatch.setattr("app.core.observability.os.kill", _raise_perm)
    assert _is_pid_alive(12345) is True

    # Single-worker registry without multiproc dir
    single = MetricsRegistry(multiproc_dir="")
    single._write_worker_snapshot()
    single.cleanup_worker_file()

    # Malformed list rows & corrupted JSON file
    reqs: dict[tuple[str, str, int], int] = {}
    dur_sum: dict[tuple[str, str], float] = {}
    dur_count: dict[tuple[str, str], int] = {}
    deliveries: dict[str, int] = {}
    _merge_worker_payload(
        {
            "http_requests": [["short"]],
            "duration_sum": [["GET", "/ok", 0.2], ["bad"]],
            "duration_count": [["GET", "/ok", 1], ["bad"]],
            "webhook_deliveries": {"delivered": 2},
        },
        reqs,
        dur_sum,
        dur_count,
        deliveries,
    )
    assert dur_count == {("GET", "/ok"): 1}
    assert deliveries == {"delivered": 2}

    bad_json = tmp_path / "worker-corrupt.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    assert MetricsRegistry._load_json_dict(bad_json) is None

    # Unwritable path (file blocking directory) exercises OSError branches safely
    blocking_file = tmp_path / "not_a_dir"
    blocking_file.write_text("x", encoding="utf-8")
    broken_reg = MetricsRegistry(multiproc_dir=str(blocking_file))
    broken_reg._write_worker_snapshot()
    broken_reg.cleanup_worker_file()

    # H-07: Forced flush + atomic temp cleanup when os.replace raises OSError
    err_dir = tmp_path / "replace_err"
    err_reg = MetricsRegistry(multiproc_dir=str(err_dir))
    err_reg._maybe_flush_multiproc(force=True)
    assert (err_dir / f"worker-{os.getpid()}.json").exists()

    def _fail_replace(_src: object, _dst: object) -> None:
        raise OSError("simulated replace failure")

    monkeypatch.setattr("app.core.observability.os.replace", _fail_replace)
    err_reg._write_worker_snapshot()
    assert list(err_dir.glob(".worker-*.tmp")) == []

    # L-03: OSError while unlinking a dead worker file is suppressed cleanly
    dead_file = err_dir / "worker-99999998.json"
    dead_file.write_text("{}", encoding="utf-8")

    def _fail_unlink(_self: Path, *, missing_ok: bool = False) -> None:
        del missing_ok
        raise OSError("unlink denied")

    monkeypatch.setattr("app.core.observability._is_pid_alive", lambda _pid: False)
    monkeypatch.setattr(Path, "unlink", _fail_unlink)
    assert err_reg._read_active_worker_file(dead_file) is None


def _stress_metrics_worker(
    reg: MetricsRegistry,
    barrier: threading.Barrier,
    metric_re: re.Pattern[str],
    errors: list[Exception],
) -> None:
    try:
        barrier.wait(timeout=5.0)
        last_seen = 0
        for idx in range(50):
            reg.record_request(
                method="GET", path="/stress", status_code=200, duration_seconds=0.001
            )
            if idx % 10 == 0:
                rendered = reg.render_prometheus({})
                match = metric_re.search(rendered)
                assert match is not None
                val = int(match.group(1))
                assert val >= last_seen
                last_seen = val
    except Exception as exc:
        errors.append(exc)


def test_h07_metrics_registry_multithreaded_multiproc_stress(tmp_path: Path) -> None:
    """H-07: 8 threads concurrently recording and rendering Prometheus keep exact counts."""
    mp_dir = tmp_path / "stress_mp"
    reg = MetricsRegistry(multiproc_dir=str(mp_dir))
    metric_re = re.compile(
        r'hostgrid_http_requests_total\{method="GET",path="/stress",status="200"\}\s+(\d+)'
    )
    errors: list[Exception] = []
    barrier = threading.Barrier(8)
    threads = [
        threading.Thread(target=_stress_metrics_worker, args=(reg, barrier, metric_re, errors))
        for _ in range(8)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)

    assert errors == []
    final_out = reg.render_prometheus({})
    final_match = metric_re.search(final_out)
    assert final_match is not None
    assert int(final_match.group(1)) == 400
    assert list(mp_dir.glob(".worker-*.tmp")) == []


@pytest.mark.asyncio
async def test_acquire_bucket_lock_executes_advisory_lock_on_postgresql() -> None:
    """Cover PostgreSQL pg_advisory_xact_lock execution in rate_limit_store."""
    executed: list[str] = []
    mock_session = AsyncMock(spec=AsyncSession)
    mock_session.get_bind = MagicMock(
        return_value=SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))
    )

    async def _capture(stmt: object, *_args: object, **_kwargs: object) -> None:
        executed.append(str(stmt))

    mock_session.execute = AsyncMock(side_effect=_capture)
    await _acquire_bucket_lock(mock_session, "10.0.0.1:/api/v1/auth/login")
    assert any("pg_advisory_xact_lock" in sql for sql in executed)


def test_run_with_pg_migration_lock_helper_directly() -> None:
    """Exercise app.db.migration_lock directly for 100% coverage of lock helper."""
    pg_conn = _FakeAlembicConn("postgresql")
    called: list[str] = []
    run_with_pg_migration_lock(pg_conn, lambda: called.append("ran"))  # type: ignore[arg-type]
    assert called == ["ran"]
    assert pg_conn.commits == 2

    failing = _FakeAlembicConn("postgresql", in_tx=True)
    with pytest.raises(RuntimeError, match="fail"):
        run_with_pg_migration_lock(
            failing,  # type: ignore[arg-type]
            MagicMock(side_effect=RuntimeError("fail")),
        )
    assert failing.rollbacks == 1

    sqlite_conn = _FakeAlembicConn("sqlite")
    run_with_pg_migration_lock(sqlite_conn, lambda: None)  # type: ignore[arg-type]
    assert sqlite_conn.executed_sql == []


def _load_alembic_env_module(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """Import server/alembic/env.py safely with stubbed alembic.context."""
    env_path = Path(__file__).resolve().parents[1] / "alembic" / "env.py"
    fake_ctx = SimpleNamespace(
        config=SimpleNamespace(config_file_name=None, config_ini_section="alembic"),
        is_offline_mode=lambda: True,
        configure=MagicMock(),
        run_migrations=MagicMock(),
    )

    @contextmanager
    def _begin_tx() -> Iterator[None]:
        yield

    fake_ctx.begin_transaction = _begin_tx
    monkeypatch.setattr("alembic.context.config", fake_ctx.config, raising=False)
    monkeypatch.setattr("alembic.context.is_offline_mode", fake_ctx.is_offline_mode, raising=False)
    monkeypatch.setattr("alembic.context.configure", fake_ctx.configure, raising=False)
    monkeypatch.setattr(
        "alembic.context.begin_transaction", fake_ctx.begin_transaction, raising=False
    )
    monkeypatch.setattr("alembic.context.run_migrations", fake_ctx.run_migrations, raising=False)

    spec = importlib.util.spec_from_file_location("hostgrid_alembic_env_test", env_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_alembic_do_run_migrations_uses_pg_advisory_lock_and_unlocks_on_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Alembic env.py acquires/commits pg_advisory_lock and unlocks even after failure."""
    mod = _load_alembic_env_module(monkeypatch)
    pg_conn = _FakeAlembicConn("postgresql")
    mod.do_run_migrations(pg_conn)
    joined_ok = "\n".join(pg_conn.executed_sql)
    assert "pg_advisory_lock" in joined_ok
    assert "pg_advisory_unlock" in joined_ok
    assert pg_conn.commits == 2

    # Failure path must rollback aborted tx and still release advisory lock
    monkeypatch.setattr(
        "alembic.context.run_migrations",
        MagicMock(side_effect=RuntimeError("boom")),
        raising=False,
    )
    failing_conn = _FakeAlembicConn("postgresql", in_tx=True)
    with pytest.raises(RuntimeError, match="boom"):
        mod.do_run_migrations(failing_conn)
    assert failing_conn.rollbacks == 1
    assert "pg_advisory_unlock" in "\n".join(failing_conn.executed_sql)

    # SQLite skips PG advisory lock
    monkeypatch.setattr("alembic.context.run_migrations", MagicMock(), raising=False)
    sqlite_conn = _FakeAlembicConn("sqlite")
    mod.do_run_migrations(sqlite_conn)
    assert sqlite_conn.executed_sql == []


@pytest.mark.asyncio
async def test_bootstrap_startup_state_acquires_pg_advisory_xact_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify multi-worker startup bootstrap serializes via pg_advisory_xact_lock on PG."""
    executed: list[str] = []
    mock_session = AsyncMock(spec=AsyncSession)
    mock_session.get_bind = MagicMock(
        return_value=SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))
    )

    async def _capture_execute(stmt: object, *_args: object, **_kwargs: object) -> None:
        executed.append(str(stmt))

    mock_session.execute = AsyncMock(side_effect=_capture_execute)
    mock_session.__aenter__ = AsyncMock(return_value=mock_session)
    mock_session.__aexit__ = AsyncMock(return_value=None)
    factory = MagicMock(spec=async_sessionmaker, return_value=mock_session)

    monkeypatch.setattr("app.main.seed_eol_catalog", AsyncMock(return_value=0))
    monkeypatch.setattr("app.main.ensure_bootstrap_admin", AsyncMock(return_value=False))
    settings = Settings(HOSTGRID_ENV="testing", HOSTGRID_JWT_SECRET=secrets.token_hex(32))
    await _bootstrap_startup_state(factory, settings)
    assert any("pg_advisory_xact_lock" in sql for sql in executed)
    mock_session.commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_worker_healthcheck_success_and_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Verify standalone worker --healthcheck returns 0 on reachable DB and 1 on broken DB."""
    ok_settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'worker_ok.db'}",
    )
    monkeypatch.setattr("app.worker.get_settings", lambda: ok_settings)
    assert await check_worker_db_health() == 0

    bad_settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL="sqlite+aiosqlite:////nonexistent/dir/cannot_open.db",
    )
    monkeypatch.setattr("app.worker.get_settings", lambda: bad_settings)
    assert await check_worker_db_health() == 1


def test_worker_main_healthcheck_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify `app.worker.main(['--healthcheck'])` exits with check_worker_db_health code."""
    monkeypatch.setattr("app.worker.check_worker_db_health", AsyncMock(return_value=0))
    with pytest.raises(SystemExit) as exc_info:
        worker_main(["--healthcheck"])
    assert exc_info.value.code == 0
