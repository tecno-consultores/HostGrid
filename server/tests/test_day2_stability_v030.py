# SPDX-License-Identifier: GPL-3.0-only
"""Phase 1 Day-2 stability tests: post-commit Syslog TLS, retention, PG Outbox, and async jobs."""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import os
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from sqlalchemy import func, select

from app.core.config import Settings
from app.core.errors import DomainError
from app.core.security import utc_now
from app.core.syslog_sink import (
    SyslogSiemSink,
    configure_syslog_sink,
    flush_syslog_sink,
    get_syslog_dropped_count,
)
from app.db.base import create_engine_and_sessionmaker
from app.db.models import (
    AlertDelivery,
    AlertWebhook,
    AuditLog,
    BackgroundJob,
    Finding,
    Host,
    IdempotencyRecord,
    MfaChallenge,
    RevokedToken,
    Snapshot,
    SnapshotDriftItem,
    SnapshotPackage,
    User,
    WebhookOutbox,
)
from app.db.schema import init_schema
from app.services.alerts_service import (
    _post_signed_payload,
    dispatch_alert_event,
    process_due_webhook_outbox,
    validate_webhook_target_url,
)
from app.services.jobs_service import (
    JOB_TYPE_RETENTION_PRUNE,
    _build_worker_id,
    _claim_next_job,
    _select_claimable_job,
    enqueue_background_job,
    ensure_scheduled_retention_job,
    run_worker_loop,
    run_worker_tick,
)
from app.services.ops_service import collect_db_metrics_gauges
from app.services.worm import append_audit_log
from tests.conftest import login_as


def _generate_localhost_tls_pair(tmp_path: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "syslog-cert.pem"
    key_path = tmp_path / "syslog-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def test_syslog_tls13_rfc5425_and_queue_drop_counter(tmp_path: Path) -> None:
    """Verify RFC 5425 TLS 1.3 octet-counted framing and bounded queue drop accounting."""
    cert_path, key_path = _generate_localhost_tls_pair(tmp_path)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    received: list[bytes] = []
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(1)
    srv_sock.settimeout(5.0)
    port = srv_sock.getsockname()[1]

    def _accept_once() -> None:
        try:
            conn, _ = srv_sock.accept()
            with conn, server_ctx.wrap_socket(conn, server_side=True) as tls_conn:
                received.append(tls_conn.recv(4096))
        finally:
            srv_sock.close()

    thread = threading.Thread(target=_accept_once, daemon=True)
    thread.start()

    try:
        configure_syslog_sink(f"tls://127.0.0.1:{port}", ca_cert=str(cert_path))
        sink = SyslogSiemSink(f"tls://127.0.0.1:{port}", ca_cert=str(cert_path))
        assert sink.enabled is True
        assert sink.emit(severity=5, msgid="worm.tls", message="audit-tls-ok") is True
        assert sink.flush(timeout=3.0) is True
        thread.join(timeout=3.0)
        assert received
        frame = received[0].decode("utf-8")
        prefix, body = frame.split(" ", 1)
        assert int(prefix) == len(body.encode("utf-8"))
        assert "worm.tls" in body and "audit-tls-ok" in body
        assert get_syslog_dropped_count() >= 0

        with pytest.raises(ValueError, match="udp://, tcp://, or tls://"):
            sink.configure("http://127.0.0.1:514")

        full_sink = SyslogSiemSink()
        full_sink.configure("udp://127.0.0.1:9")
        full_sink._queue = full_sink._queue.__class__(maxsize=1)  # noqa: SLF001
        full_sink._worker = threading.Thread(target=lambda: None)  # noqa: SLF001
        full_sink._queue.put_nowait(("udp", "127.0.0.1", 9, "", b"busy"))  # noqa: SLF001
        full_sink._ensure_worker = lambda: None  # type: ignore[method-assign]  # noqa: SLF001
        assert full_sink.emit(severity=4, msgid="drop.test", message="overflow") is False
        assert full_sink.dropped_total == 1
    finally:
        configure_syslog_sink("")
        flush_syslog_sink(timeout=1.0)


async def test_worm_syslog_emits_only_after_commit_and_discards_on_rollback(
    app_instance: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify rolled-back transactions never leak phantom WORM events to Syslog SIEM."""
    emitted: list[str] = []

    def _capture(*, severity: int, msgid: str, message: str, facility: int = 10) -> bool:
        emitted.append(f"{severity}:{msgid}:{message}:{facility}")
        return True

    monkeypatch.setattr("app.services.worm.emit_syslog_event", _capture)

    async with app_instance.state.session_factory() as session:
        await append_audit_log(
            session,
            actor_id=None,
            actor_username="ghost_actor",
            action="test.rolled_back_event",
            resource_type="test",
            resource_id="rb-1",
        )
        assert emitted == []
        await session.rollback()
        assert emitted == []

        await append_audit_log(
            session,
            actor_id=None,
            actor_username="real_actor",
            action="test.committed_event",
            resource_type="test",
            resource_id="cm-1",
        )
        assert emitted == []
        await session.commit()

    assert len(emitted) == 1
    assert "test.committed_event" in emitted[0]


async def _seed_retention_fixture(app_instance: FastAPI) -> UUID:
    now = utc_now()
    old_ts = now - timedelta(days=120)
    async with app_instance.state.session_factory() as session:
        host = Host(
            hostname="retention-host.internal",
            machine_id_hash=secrets.token_hex(32),
            os_family="debian",
            os_name="Debian 12",
            os_version="12",
            kernel_version="6.1.0",
            arch="amd64",
            init_system="systemd",
            connectivity_mode="lan",
            environment="prod",
            eol_status="supported",
        )
        session.add(host)
        await session.flush()
        await _seed_host_snapshots(session, host.id, now=now, old_ts=old_ts)
        await _seed_expired_ops_rows(session, now=now, old_ts=old_ts)
        await session.commit()
        return host.id


async def _seed_host_snapshots(
    session: object,
    host_id: UUID,
    *,
    now: dt.datetime,
    old_ts: dt.datetime,
) -> None:
    from sqlalchemy.ext.asyncio import AsyncSession

    assert isinstance(session, AsyncSession)
    prev_id: UUID | None = None
    for idx in range(7):
        ts = old_ts + timedelta(hours=idx) if idx < 5 else now - timedelta(hours=2 - (idx - 5))
        snap = Snapshot(
            host_id=host_id,
            previous_snapshot_id=prev_id,
            ingestion_source="agent_online",
            agent_version="0.2.0",
            collected_at=ts,
            ingested_at=ts,
            hardening_index=75,
        )
        session.add(snap)
        await session.flush()
        session.add(
            SnapshotPackage(
                snapshot_id=snap.id,
                package_manager="dpkg",
                name="openssl",
                version="3.0.11-1~deb12u2",
                arch="amd64",
            )
        )
        session.add(
            Finding(
                snapshot_id=snap.id,
                host_id=host_id,
                fingerprint=f"fp-{idx}-{secrets.token_hex(8)}",
                rule_id="SSH-7408",
                source_tool="lynis",
                category="ssh",
                severity="medium",
                base_severity="medium",
                confidence="high",
                title="SSH check",
                description="desc",
                remediation="fix",
                contextual_score=5.0,
            )
        )
        if prev_id is not None:
            session.add(
                SnapshotDriftItem(
                    snapshot_id=snap.id,
                    previous_snapshot_id=prev_id,
                    fingerprint=f"drift-{idx}",
                    status="new",
                    category="ssh",
                    severity="low",
                    title="Drift",
                )
            )
        prev_id = snap.id


async def _seed_expired_ops_rows(
    session: object,
    *,
    now: dt.datetime,
    old_ts: dt.datetime,
) -> None:
    from sqlalchemy.ext.asyncio import AsyncSession

    assert isinstance(session, AsyncSession)
    admin_user = (
        await session.execute(select(User).where(User.username == "admin_u"))
    ).scalar_one()
    session.add(
        IdempotencyRecord(
            idempotency_key=str(uuid4()),
            endpoint="snapshots",
            actor_scope="agent:test",
            status_code=201,
            response_json={"ok": True},
            created_at=now - timedelta(days=30),
        )
    )
    wh = AlertWebhook(
        name="Old Delivery Hook",
        target_url="https://hooks.example.com/retention",
        secret_encrypted=f"placeholder-enc-{secrets.token_hex(8)}",
        events_json=["ops.test"],
        is_active=True,
        created_by=admin_user.id,
    )
    session.add(wh)
    await session.flush()
    session.add(
        AlertDelivery(
            webhook_id=wh.id,
            event_type="ops.test",
            payload_sha256="a" * 64,
            status="delivered",
            http_status=200,
            delivered_at=old_ts,
        )
    )
    session.add(
        RevokedToken(
            jti=f"jti-{secrets.token_hex(8)}",
            user_id=admin_user.id,
            expires_at=now - timedelta(hours=2),
        )
    )
    session.add(
        MfaChallenge(
            challenge_hash=secrets.token_hex(32),
            user_id=admin_user.id,
            expires_at=now - timedelta(hours=2),
        )
    )


async def test_retention_prune_dry_run_and_snapshot_preservation(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """Verify Day-2 retention dry-run & execution preserve min_keep snapshots and purge older."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    host_id = await _seed_retention_fixture(app_instance)

    dry = await api_client.post("/api/v1/ops/maintenance/prune?dry_run=true", headers=admin_hdr)
    assert dry.status_code == 200
    dry_body = dry.json()
    assert dry_body["dry_run"] is True
    assert dry_body["pruned_snapshots"] == 2
    assert dry_body["pruned_alert_deliveries"] == 1
    assert dry_body["pruned_idempotency_records"] == 1
    assert dry_body["pruned_revoked_tokens"] == 1
    assert dry_body["pruned_mfa_challenges"] == 1

    real = await api_client.post("/api/v1/ops/maintenance/prune", headers=admin_hdr)
    assert real.status_code == 200
    real_body = real.json()
    assert real_body["dry_run"] is False
    assert real_body["pruned_snapshots"] == 2
    assert real_body["pruned_alert_deliveries"] == 1
    assert real_body["pruned_idempotency_records"] == 1

    async with app_instance.state.session_factory() as session:
        remaining = int(
            (
                await session.execute(
                    select(func.count(Snapshot.id)).where(Snapshot.host_id == host_id)
                )
            ).scalar_one()
        )
        assert remaining == 5

    verify = await api_client.get("/api/v1/audit/verify", headers=admin_hdr)
    assert verify.status_code == 200 and verify.json()["valid"] is True


async def test_webhook_outbox_backoff_dlq_and_recovery(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """Verify non-blocking webhook outbox enqueue, exponential retry, dead_letter, and recovery."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    created = await api_client.post(
        "/api/v1/alerts/webhooks",
        headers=admin_hdr,
        json={
            "name": "Outbox Retry Hook",
            "target_url": "https://alerts.example.com/outbox",
            "secret": "placeholder-outbox-hmac-secret-123456",
            "events": ["cve.critical_exposed"],
            "is_active": True,
        },
    )
    assert created.status_code == 201
    wh_id = UUID(created.json()["id"])

    async with app_instance.state.session_factory() as session:
        immediate_res = await dispatch_alert_event(
            session,
            settings=app_instance.state.settings,
            event_type="cve.critical_exposed",
            payload={"host_id": str(uuid4()), "critical_cves_count": 2},
            transport=None,
        )
        assert immediate_res == []
        outbox_rows = (
            await session.execute(select(WebhookOutbox).where(WebhookOutbox.webhook_id == wh_id))
        ).scalars().all()
        assert len(outbox_rows) == 1
        assert outbox_rows[0].status == "pending"

    fail_transport = httpx.MockTransport(lambda _req: httpx.Response(status_code=503))
    ok_transport = httpx.MockTransport(lambda _req: httpx.Response(status_code=200))

    async with app_instance.state.session_factory() as session:
        n1 = await process_due_webhook_outbox(
            session,
            settings=app_instance.state.settings,
            transport=fail_transport,
            metrics=app_instance.state.metrics,
        )
        assert n1 == 1
        row = (
            await session.execute(select(WebhookOutbox).where(WebhookOutbox.webhook_id == wh_id))
        ).scalar_one()
        assert row.status == "retrying"
        assert row.attempts == 1
        row.next_attempt_at = utc_now() - timedelta(seconds=1)
        await session.commit()

        n2 = await process_due_webhook_outbox(
            session,
            settings=app_instance.state.settings,
            transport=ok_transport,
            metrics=app_instance.state.metrics,
        )
        assert n2 == 1
        row2 = (
            await session.execute(select(WebhookOutbox).where(WebhookOutbox.webhook_id == wh_id))
        ).scalar_one()
        assert row2.status == "delivered"
        assert row2.attempts == 2

        # Exhaust attempts -> dead_letter
        dlq_item = WebhookOutbox(
            webhook_id=wh_id,
            event_type="cve.critical_exposed",
            payload_json={"attempt": "dlq"},
            status="retrying",
            attempts=4,
            max_attempts=5,
            next_attempt_at=utc_now() - timedelta(seconds=1),
        )
        session.add(dlq_item)
        await session.commit()
        n3 = await process_due_webhook_outbox(
            session,
            settings=app_instance.state.settings,
            transport=fail_transport,
        )
        assert n3 == 1
        await session.refresh(dlq_item)
        assert dlq_item.status == "dead_letter"

        # Inactive webhook in outbox -> dead_letter without HTTP call
        wh_obj = (
            await session.execute(select(AlertWebhook).where(AlertWebhook.id == wh_id))
        ).scalar_one()
        wh_obj.is_active = False
        inactive_item = WebhookOutbox(
            webhook_id=wh_id,
            event_type="cve.critical_exposed",
            payload_json={"inactive": True},
            status="pending",
            attempts=0,
            max_attempts=5,
            next_attempt_at=utc_now() - timedelta(seconds=1),
        )
        session.add(inactive_item)
        await session.commit()
        n4 = await process_due_webhook_outbox(
            session,
            settings=app_instance.state.settings,
            transport=ok_transport,
        )
        assert n4 == 1
        await session.refresh(inactive_item)
        assert inactive_item.status == "dead_letter"

        # Active in_progress lease is skipped; stale in_progress lease (>120s) is reclaimed
        wh_obj.is_active = True
        fresh_lease = WebhookOutbox(
            webhook_id=wh_id,
            event_type="cve.critical_exposed",
            payload_json={"lease": "fresh"},
            status="in_progress",
            attempts=0,
            max_attempts=5,
            next_attempt_at=utc_now() - timedelta(seconds=10),
            updated_at=utc_now(),
        )
        stale_lease = WebhookOutbox(
            webhook_id=wh_id,
            event_type="cve.critical_exposed",
            payload_json={"lease": "stale"},
            status="in_progress",
            attempts=0,
            max_attempts=5,
            next_attempt_at=utc_now() - timedelta(seconds=200),
            updated_at=utc_now() - timedelta(seconds=180),
        )
        session.add_all([fresh_lease, stale_lease])
        await session.commit()
        n5 = await process_due_webhook_outbox(
            session,
            settings=app_instance.state.settings,
            transport=ok_transport,
        )
        assert n5 == 1
        await session.refresh(fresh_lease)
        await session.refresh(stale_lease)
        assert fresh_lease.status == "in_progress"
        assert stale_lease.status == "delivered"


async def test_webhook_invalid_port_and_idna_sni_encoding(
    app_instance: FastAPI,
) -> None:
    """REQ-005: Reject invalid parsed.port with 422 SSRF error and encode IDN SNI via idna."""
    settings = app_instance.state.settings
    for bad_url in (
        "https://alerts.example.com:99999/hook",
        "https://alerts.example.com:notaport/hook",
    ):
        with pytest.raises(DomainError) as exc_info:
            validate_webhook_target_url(bad_url, settings=settings)
        assert exc_info.value.status_code == 422
        assert exc_info.value.error_type == "urn:hostgrid:error:webhook_ssrf_blocked"

    captured_sni: list[bytes | None] = []

    def _capture_sni(req: httpx.Request) -> httpx.Response:
        captured_sni.append(req.extensions.get("sni_hostname"))
        return httpx.Response(status_code=200)

    status, http_status, err = await _post_signed_payload(
        request_url="https://93.184.216.34:443/hook",
        host_header="xn--bcher-kva.example",
        sni_hostname="b\u00fccher.example",
        event_type="ops.test",
        timestamp="2026-01-01T00:00:00Z",
        signature="sha256=deadbeef",
        body_bytes=b"{}",
        timeout_sec=2.0,
        transport=httpx.MockTransport(_capture_sni),
    )
    assert status == "delivered" and http_status == 200 and err is None
    assert captured_sni == [b"xn--bcher-kva.example"]


async def test_async_cve_rescan_job_lifecycle_worker_and_rbac(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """Verify POST /cves/rescan-fleet?async_mode=true -> 202, worker execution, and /ops/jobs."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    viewer_tok = await login_as(api_client, "viewer_u", "ViewPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    viewer_hdr = {"Authorization": f"Bearer {viewer_tok}"}

    assert (await api_client.get("/api/v1/ops/jobs", headers=viewer_hdr)).status_code == 403
    assert (
        await api_client.post("/api/v1/cves/rescan-fleet?async_mode=true", headers=viewer_hdr)
    ).status_code == 403

    queued = await api_client.post("/api/v1/cves/rescan-fleet?async_mode=true", headers=admin_hdr)
    assert queued.status_code == 202
    job_body = queued.json()
    job_id = job_body["id"]
    assert job_body["job_type"] == "cve.rescan_fleet"
    assert job_body["status"] == "pending"

    outbox_n, job_ran = await run_worker_tick(
        app_instance.state.session_factory,
        settings=app_instance.state.settings,
        worker_id="test-worker-1",
        metrics=app_instance.state.metrics,
    )
    assert outbox_n == 0 and job_ran is True

    detail = await api_client.get(f"/api/v1/ops/jobs/{job_id}", headers=admin_hdr)
    assert detail.status_code == 200
    assert detail.json()["status"] == "completed"
    assert detail.json()["finished_at"] is not None

    listing = await api_client.get("/api/v1/ops/jobs?limit=10&offset=0", headers=admin_hdr)
    assert listing.status_code == 200
    assert listing.json()["total"] >= 1

    missing = await api_client.get(f"/api/v1/ops/jobs/{uuid4()}", headers=admin_hdr)
    assert missing.status_code == 404

    # Retention scheduled job idempotency & execution + unsupported job failure/retry
    async with app_instance.state.session_factory() as session:
        assert await ensure_scheduled_retention_job(session, interval_minutes=60) is True
        assert await ensure_scheduled_retention_job(session, interval_minutes=60) is False
        ret_job = (
            await session.execute(
                select(BackgroundJob).where(BackgroundJob.job_type == JOB_TYPE_RETENTION_PRUNE)
            )
        ).scalar_one()
        ret_job.run_after = utc_now() - timedelta(seconds=1)
        await session.commit()

    _, ret_ran = await run_worker_tick(
        app_instance.state.session_factory,
        settings=app_instance.state.settings,
        worker_id="test-worker-2",
    )
    assert ret_ran is True

    async with app_instance.state.session_factory() as session:
        bad = await enqueue_background_job(
            session, job_type="unknown.job", payload={}, actor_id=None, max_attempts=2
        )
        bad_id = bad.id

    await run_worker_tick(app_instance.state.session_factory, settings=app_instance.state.settings)
    async with app_instance.state.session_factory() as session:
        bad_row = (
            await session.execute(select(BackgroundJob).where(BackgroundJob.id == bad_id))
        ).scalar_one()
        assert bad_row.status == "pending" and bad_row.attempts == 1
        bad_row.run_after = utc_now() - timedelta(seconds=1)
        await session.commit()

    await run_worker_tick(app_instance.state.session_factory, settings=app_instance.state.settings)
    async with app_instance.state.session_factory() as session:
        bad_row2 = (
            await session.execute(select(BackgroundJob).where(BackgroundJob.id == bad_id))
        ).scalar_one()
        assert bad_row2.status == "failed" and bad_row2.finished_at is not None

    # Cooperative worker loop stops cleanly on stop_event
    stop_event = asyncio.Event()
    short_settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=app_instance.state.settings.hostgrid_jwt_secret,  # qa-secret-fixture-ok
        DATABASE_URL=app_instance.state.settings.database_url,
        HOSTGRID_WORKER_POLL_INTERVAL_SEC=0.2,
    )
    loop_task = asyncio.create_task(
        run_worker_loop(
            app_instance.state.session_factory,
            settings=short_settings,
            stop_event=stop_event,
        )
    )
    await asyncio.sleep(0.05)
    stop_event.set()
    await asyncio.wait_for(loop_task, timeout=2.0)

    metrics = await api_client.get("/api/v1/ops/metrics", headers=admin_hdr)
    assert metrics.status_code == 200
    assert "hostgrid_syslog_dropped_total" in metrics.text
    assert "hostgrid_background_jobs_pending_total" in metrics.text
    assert "hostgrid_webhook_outbox_pending_total" in metrics.text


async def test_standalone_worker_entrypoint_wires_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify standalone app.worker initializes and disposes resources cleanly."""
    from app import worker

    called: list[str] = []
    settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'standalone_worker.db'}",
    )

    async def _fake_loop(
        _factory: object,
        *,
        settings: Settings,
        stop_event: asyncio.Event,
        metrics: object = None,
        mode: str = "embedded",
    ) -> None:
        from app.core.observability import MetricsRegistry

        assert settings.hostgrid_env == "testing"
        assert isinstance(metrics, MetricsRegistry)
        assert mode == "standalone"
        called.append("ran")
        stop_event.set()

    monkeypatch.setattr(worker, "get_settings", lambda: settings)
    monkeypatch.setattr(worker, "run_worker_loop", _fake_loop)
    await worker.run_standalone_worker()
    assert called == ["ran"]

    ran_main: list[str] = []

    def _fake_asyncio_run(coro: object) -> None:
        if hasattr(coro, "close"):
            coro.close()
        ran_main.append("main")

    monkeypatch.setattr("app.worker.asyncio.run", _fake_asyncio_run)
    worker.main()
    assert ran_main == ["main"]


async def test_lifespan_embedded_worker_batched_rescan_and_error_branches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover lifespan embedded worker start/cancel, batched rescan progress, and fallback paths."""
    from app.main import create_app
    from app.services.jobs_service import (
        JOB_TYPE_CVE_RESCAN_FLEET,
        _safe_worker_iteration,
        _wait_for_poll_or_stop,
    )
    from app.services.ops_service import _delete_snapshot_batch, _resolve_retention_windows

    assert _resolve_retention_windows(None) == (90, 5, 90, 7)

    db_url = f"sqlite+aiosqlite:///{tmp_path / 'dev_lifespan.db'}"
    jwt_secret = secrets.token_hex(32)
    dev_settings = Settings(
        HOSTGRID_ENV="development",
        HOSTGRID_JWT_SECRET=jwt_secret,
        DATABASE_URL=db_url,
        HOSTGRID_ENABLE_EMBEDDED_WORKER=True,
        HOSTGRID_WORKER_POLL_INTERVAL_SEC=30.0,
    )
    embedded_app = create_app(dev_settings)
    async with embedded_app.router.lifespan_context(embedded_app):
        await asyncio.sleep(0)

    manual_settings = Settings(
        HOSTGRID_ENV="development",
        HOSTGRID_JWT_SECRET=jwt_secret,
        DATABASE_URL=db_url,
        HOSTGRID_ENABLE_EMBEDDED_WORKER=False,
    )
    app = create_app(manual_settings)
    async with app.router.lifespan_context(app):
        async with app.state.session_factory() as session:
            assert await _delete_snapshot_batch(session, []) == 0
            host = Host(
                hostname="batch-progress-host",
                machine_id_hash=secrets.token_hex(32),
                os_family="debian",
                os_name="Debian 12",
                os_version="12",
                kernel_version="6.1.0",
                arch="amd64",
                init_system="systemd",
                connectivity_mode="lan",
                environment="prod",
                eol_status="supported",
            )
            session.add(host)
            await session.flush()
            snap = Snapshot(
                host_id=host.id,
                ingestion_source="agent_online",
                agent_version="0.2.0",
                collected_at=utc_now(),
                ingested_at=utc_now(),
                hardening_index=80,
            )
            session.add(snap)
            await session.flush()
            session.add(
                SnapshotPackage(
                    snapshot_id=snap.id,
                    package_manager="dpkg",
                    name="openssl",
                    version="3.0.11-1~deb12u2",
                    arch="amd64",
                )
            )
            await session.commit()

            job = await enqueue_background_job(
                session,
                job_type=JOB_TYPE_CVE_RESCAN_FLEET,
                payload={"actor_username": "batch-admin"},
                actor_id=None,
            )
        # Let cooperative worker iteration process the queued rescan with real host progress
        did_work = await _safe_worker_iteration(
            app.state.session_factory,
            settings=dev_settings,
            worker_id="batch-worker",
            metrics=app.state.metrics,
        )
        assert did_work is True

        async with app.state.session_factory() as session:
            done_job = (
                await session.execute(select(BackgroundJob).where(BackgroundJob.id == job.id))
            ).scalar_one()
            assert done_job.status == "completed"
            assert done_job.progress_current == 1
            assert done_job.progress_total == 1

    # Cover _wait_for_poll_or_stop timeout branch and _safe_worker_iteration error recovery
    never_stop = asyncio.Event()
    await _wait_for_poll_or_stop(never_stop, 0.01)

    async def _boom(*_args: object, **_kwargs: object) -> tuple[int, bool]:
        raise RuntimeError("transient tick failure")

    monkeypatch.setattr("app.services.jobs_service.run_worker_tick", _boom)
    assert (
        await _safe_worker_iteration(
            app.state.session_factory,
            settings=dev_settings,
            worker_id="err-worker",
            metrics=None,
        )
        is False
    )


def _start_single_tls_syslog_server(
    cert_path: Path,
    key_path: Path,
    received: list[bytes],
    gate: threading.Event,
) -> tuple[int, threading.Thread]:
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(1)
    srv_sock.settimeout(5.0)
    port = int(srv_sock.getsockname()[1])

    def _accept() -> None:
        try:
            gate.wait(timeout=3.0)
            conn, _ = srv_sock.accept()
            with conn, server_ctx.wrap_socket(conn, server_side=True) as tls_conn:
                received.append(tls_conn.recv(4096))
        finally:
            srv_sock.close()

    thread = threading.Thread(target=_accept, daemon=True)
    thread.start()
    return port, thread


def test_h08_l04_syslog_utf8_boundary_ca_snapshot_port_guard_and_worker_resilience(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-08/L-04: Safe UTF-8 truncation, port validation, ca_cert snapshot & worker resilience."""
    sink = SyslogSiemSink()
    for bad_url in ("udp://127.0.0.1:0", "tcp://127.0.0.1:99999", "tls://127.0.0.1:notaport"):
        with pytest.raises(ValueError, match="HOSTGRID_SYSLOG_SIEM_URL"):
            sink.configure(bad_url)
    sink.configure("udp://127.0.0.1")
    assert sink.enabled is True

    # 4095-byte ASCII prefix + 4-byte UTF-8 emoji must truncate on codepoint boundary <= 4096B
    prefix_probe = sink.format_rfc5424(severity=5, msgid="utf8.cut", message="x")
    pad_len = 4095 - (len(prefix_probe) - 1)
    raw_bytes = sink.format_rfc5424(
        severity=5,
        msgid="utf8.cut",
        message=("a" * pad_len) + "\U0001f525tail",
    )
    assert len(raw_bytes) <= 4096
    decoded = raw_bytes.decode("utf-8")
    assert decoded.endswith("a")

    # Queued ca_cert snapshot survives immediate configure("") before TLS delivery completes
    cert_path, key_path = _generate_localhost_tls_pair(tmp_path)
    received: list[bytes] = []
    gate = threading.Event()
    port, server_thread = _start_single_tls_syslog_server(cert_path, key_path, received, gate)
    tls_sink = SyslogSiemSink(f"tls://127.0.0.1:{port}", ca_cert=str(cert_path))
    assert tls_sink.emit(severity=5, msgid="ca.snap", message="survives-clear") is True
    tls_sink.configure("")
    gate.set()
    assert tls_sink.flush(timeout=3.0) is True
    server_thread.join(timeout=3.0)
    assert received and b"survives-clear" in received[0]

    # Non-OSError in _transmit returns False, and unexpected RuntimeError never kills worker loop
    def _empty_addrinfo(*_args: object, **_kwargs: object) -> list[object]:
        return []

    monkeypatch.setattr("app.core.syslog_sink.socket.getaddrinfo", _empty_addrinfo)
    assert sink._transmit("udp", "127.0.0.1", 514, b"payload") is False

    seen: list[bytes] = []
    resilient = SyslogSiemSink("udp://127.0.0.1:514")

    def _flaky_transmit(
        _scheme: str, _host: str, _port: int, payload: bytes, ca_cert: str = ""
    ) -> bool:
        del ca_cert
        if b"boom-first" in payload:
            raise RuntimeError("unexpected worker fault")
        seen.append(payload)
        return True

    monkeypatch.setattr(resilient, "_transmit", _flaky_transmit)
    assert resilient.emit(severity=4, msgid="m1", message="boom-first") is True
    assert resilient.emit(severity=4, msgid="m2", message="second-still-delivered") is True
    assert resilient.flush(timeout=3.0) is True
    assert len(seen) == 1 and b"second-still-delivered" in seen[0]


async def test_h03_m05_stale_job_reclaim_exhausted_fail_worker_id_and_startup_resilience(
    app_instance: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-03/M-05: Stale running job reclaim, exhausted fail, PID/mode ID & startup DB resilience."""
    pid_str = str(os.getpid())
    assert f"-{pid_str}-standalone" in _build_worker_id("standalone")
    assert f"-{pid_str}-embedded" in _build_worker_id("embedded")

    now = utc_now()
    stale_at = now - timedelta(seconds=1000)
    async with app_instance.state.session_factory() as session:
        exhausted = BackgroundJob(
            job_type=JOB_TYPE_RETENTION_PRUNE,
            status="running",
            payload_json={"actor_username": "stale-test"},
            attempts=3,
            max_attempts=3,
            run_after=stale_at,
            locked_by="dead-worker-1",
            locked_at=stale_at,
        )
        reclaimable = BackgroundJob(
            job_type=JOB_TYPE_RETENTION_PRUNE,
            status="running",
            payload_json={"actor_username": "stale-test"},
            attempts=1,
            max_attempts=3,
            run_after=stale_at + timedelta(seconds=1),
            locked_by="dead-worker-2",
            locked_at=stale_at,
        )
        fresh = BackgroundJob(
            job_type=JOB_TYPE_RETENTION_PRUNE,
            status="running",
            payload_json={"actor_username": "live-test"},
            attempts=1,
            max_attempts=3,
            run_after=now,
            locked_by="live-worker",
            locked_at=now,
        )
        session.add_all([exhausted, reclaimable, fresh])
        await session.commit()
        ex_id, rec_id, fresh_id = exhausted.id, reclaimable.id, fresh.id

    async with app_instance.state.session_factory() as session:
        claimed = await _claim_next_job(session, worker_id=_build_worker_id("standalone"))
        assert claimed is not None and claimed.id == rec_id
        assert claimed.attempts == 2
        assert claimed.locked_by is not None and pid_str in claimed.locked_by

        ex_row = (
            await session.execute(select(BackgroundJob).where(BackgroundJob.id == ex_id))
        ).scalar_one()
        assert ex_row.status == "failed"
        assert ex_row.error_detail == "Worker lease expired"
        assert ex_row.finished_at is not None
        assert ex_row.locked_by is None and ex_row.locked_at is None

        fresh_row = (
            await session.execute(select(BackgroundJob).where(BackgroundJob.id == fresh_id))
        ).scalar_one()
        assert fresh_row.status == "running" and fresh_row.locked_by == "live-worker"

    # Cover PostgreSQL dialect branch in _select_claimable_job for 100% unit diff coverage
    pg_session = AsyncMock()
    pg_session.get_bind = MagicMock(
        return_value=SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))
    )
    pg_result = MagicMock()
    pg_result.scalar_one_or_none = MagicMock(return_value=None)
    pg_session.execute = AsyncMock(return_value=pg_result)
    assert await _select_claimable_job(pg_session, now=utc_now()) is None

    # M-05: Transient DB failure during initial ensure_scheduled_retention_job logs and continues
    tick_calls: list[str] = []
    stop_event = asyncio.Event()

    async def _fail_initial(*_args: object, **_kwargs: object) -> bool:
        raise RuntimeError("transient startup db unavailable")

    async def _fake_tick(*_args: object, **kwargs: object) -> tuple[int, bool]:
        tick_calls.append(str(kwargs.get("worker_id", "")))
        stop_event.set()
        return 0, False

    monkeypatch.setattr("app.services.jobs_service.ensure_scheduled_retention_job", _fail_initial)
    monkeypatch.setattr("app.services.jobs_service.run_worker_tick", _fake_tick)
    await run_worker_loop(
        app_instance.state.session_factory,
        settings=app_instance.state.settings,
        stop_event=stop_event,
        mode="standalone",
    )
    assert len(tick_calls) == 1 and f"-{pid_str}-standalone" in tick_calls[0]


async def test_m03_l06_retention_prunes_jobs_and_outbox_and_gauge_counts_in_progress(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """M-03/L-06: Prune terminal old BackgroundJob/WebhookOutbox and count in_progress gauge."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    now = utc_now()
    old_ts = now - timedelta(days=120)

    async with app_instance.state.session_factory() as session:
        admin_user = (
            await session.execute(select(User).where(User.username == "admin_u"))
        ).scalar_one()
        wh = AlertWebhook(
            name="Prune Outbox Hook",
            target_url="https://hooks.example.com/prune-outbox",
            secret_encrypted=f"placeholder-enc-{secrets.token_hex(8)}",
            events_json=["ops.test"],
            is_active=True,
            created_by=admin_user.id,
        )
        session.add(wh)
        await session.flush()
        session.add_all(
            [
                BackgroundJob(
                    job_type=JOB_TYPE_RETENTION_PRUNE,
                    status="completed",
                    updated_at=old_ts,
                    finished_at=old_ts,
                ),
                BackgroundJob(
                    job_type=JOB_TYPE_RETENTION_PRUNE,
                    status="failed",
                    updated_at=old_ts,
                    finished_at=old_ts,
                ),
                BackgroundJob(
                    job_type=JOB_TYPE_RETENTION_PRUNE,
                    status="pending",
                    updated_at=old_ts,
                ),
                BackgroundJob(
                    job_type=JOB_TYPE_RETENTION_PRUNE,
                    status="completed",
                    updated_at=now,
                    finished_at=now,
                ),
                WebhookOutbox(
                    webhook_id=wh.id,
                    event_type="ops.test",
                    payload_json={},
                    status="delivered",
                    updated_at=old_ts,
                ),
                WebhookOutbox(
                    webhook_id=wh.id,
                    event_type="ops.test",
                    payload_json={},
                    status="dead_letter",
                    updated_at=old_ts,
                ),
                WebhookOutbox(
                    webhook_id=wh.id,
                    event_type="ops.test",
                    payload_json={},
                    status="skipped_ssrf",
                    updated_at=old_ts,
                ),
                WebhookOutbox(
                    webhook_id=wh.id,
                    event_type="ops.test",
                    payload_json={},
                    status="in_progress",
                    updated_at=old_ts,
                ),
                WebhookOutbox(
                    webhook_id=wh.id,
                    event_type="ops.test",
                    payload_json={},
                    status="delivered",
                    updated_at=now,
                ),
            ]
        )
        await session.commit()

        gauges = await collect_db_metrics_gauges(session)
        assert gauges["hostgrid_webhook_outbox_pending_total"] == 1

    dry = await api_client.post("/api/v1/ops/maintenance/prune?dry_run=true", headers=admin_hdr)
    assert dry.status_code == 200
    assert dry.json()["pruned_background_jobs"] == 2
    assert dry.json()["pruned_webhook_outbox"] == 3

    real = await api_client.post("/api/v1/ops/maintenance/prune", headers=admin_hdr)
    assert real.status_code == 200
    assert real.json()["pruned_background_jobs"] == 2
    assert real.json()["pruned_webhook_outbox"] == 3

    async with app_instance.state.session_factory() as session:
        rem_jobs = list((await session.execute(select(BackgroundJob.status))).scalars().all())
        rem_outbox = list((await session.execute(select(WebhookOutbox.status))).scalars().all())
        latest_audit = (
            await session.execute(
                select(AuditLog)
                .where(AuditLog.action == "ops.auth_artifacts_pruned")
                .order_by(AuditLog.seq_num.desc())
                .limit(1)
            )
        ).scalar_one()
    assert sorted(rem_jobs) == ["completed", "pending"]
    assert sorted(rem_outbox) == ["delivered", "in_progress"]
    assert latest_audit.details_json["pruned_background_jobs"] == 2
    assert latest_audit.details_json["pruned_webhook_outbox"] == 3


async def _seed_worker_sigterm_db(db_path: Path) -> None:
    engine, factory = create_engine_and_sessionmaker(f"sqlite+aiosqlite:///{db_path}")
    try:
        await init_schema(engine)
        async with factory() as session:
            user = User(
                username="sigterm_admin",
                email="sigterm@example.local",
                password_hash=f"placeholder-{secrets.token_hex(8)}",
                role="admin",
                is_active=True,
            )
            session.add(user)
            await session.flush()
            wh = AlertWebhook(
                name="Localhost SSRF Trigger",
                target_url="https://localhost/hook",
                secret_encrypted=f"placeholder-{secrets.token_hex(8)}",
                events_json=["ops.test"],
                is_active=True,
                created_by=user.id,
            )
            session.add(wh)
            await session.flush()
            session.add(
                WebhookOutbox(
                    webhook_id=wh.id,
                    event_type="ops.test",
                    payload_json={"sigterm": True},
                    status="pending",
                    next_attempt_at=utc_now() - timedelta(seconds=5),
                )
            )
            await session.commit()
    finally:
        await engine.dispose()


def _wait_for_path(target: Path, timeout_sec: float) -> bool:
    deadline = time.monotonic() + timeout_sec
    waiter = threading.Event()
    while time.monotonic() < deadline:
        if target.exists():
            return True
        waiter.wait(0.05)
    return target.exists()


def test_m06_standalone_worker_subprocess_sigterm_clean_exit_and_cleanup(
    tmp_path: Path,
) -> None:
    """M-06: Real `python -m app.worker` subprocess exits 0 on SIGTERM and cleans metrics file."""
    db_path = tmp_path / "sigterm_worker.db"
    mp_dir = tmp_path / "metrics_mp"
    mp_dir.mkdir()
    asyncio.run(_seed_worker_sigterm_db(db_path))

    server_root = Path(__file__).resolve().parents[1]
    env = {
        **os.environ,
        "PYTHONPATH": str(server_root),
        "HOSTGRID_ENV": "testing",
        "HOSTGRID_JWT_SECRET": secrets.token_hex(32),
        "DATABASE_URL": f"sqlite+aiosqlite:///{db_path}",
        "HOSTGRID_METRICS_MULTIPROC_DIR": str(mp_dir),
        "HOSTGRID_WORKER_POLL_INTERVAL_SEC": "0.2",
    }
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-m", "app.worker"],
        cwd=str(server_root),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    worker_file = mp_dir / f"worker-{proc.pid}.json"
    try:
        assert _wait_for_path(worker_file, timeout_sec=10.0), (
            f"worker-{proc.pid}.json not created; poll={proc.poll()}"
        )
        proc.send_signal(signal.SIGTERM)
        exit_code = proc.wait(timeout=10.0)
        assert exit_code == 0, proc.stderr.read() if proc.stderr else ""
        assert not worker_file.exists()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)
