"""Hito 6 tests: rate limiting, X-Request-ID, Prometheus metrics, maintenance & HMAC webhooks."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import secrets
from datetime import timedelta
from pathlib import Path
from uuid import UUID, uuid4

import httpx
from fastapi import FastAPI
from sqlalchemy import select
from starlette.datastructures import Headers
from starlette.requests import Request

from app.core.config import Settings
from app.core.observability import JsonLogFormatter, normalize_path_bucket
from app.core.rate_limit import SlidingWindowRateLimiter, extract_client_ip
from app.core.security import utc_now
from app.core.vault import VaultCryptoEnvelope
from app.db.models import AlertDelivery, AlertWebhook, Host, MfaChallenge, RevokedToken, User
from app.db.schema import init_schema
from app.main import create_app
from app.services.alerts_service import ALERT_WEBHOOK_VAULT_PURPOSE, compute_webhook_signature
from tests.conftest import login_as


def test_rate_limiter_eviction_and_proxy_ip_extraction() -> None:
    """Verify bounded LRU eviction on rate limiter and sanitized X-Forwarded-For extraction."""
    ticks = [100.0]
    limiter = SlidingWindowRateLimiter(
        max_requests=2,
        window_seconds=10,
        max_keys=16,
        clock=lambda: ticks[0],
    )
    for idx in range(20):
        allowed, retry = limiter.check(f"ip-{idx}")
        assert allowed is True and retry == 0
    assert limiter.check("ip-19")[0] is True
    assert limiter.check("ip-19")[0] is False
    ticks[0] = 112.0
    assert limiter.check("ip-19")[0] is True

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/auth/login",
        "headers": Headers({"x-forwarded-for": "203.0.113.9, 10.0.0.1"}).raw,
        "client": ("127.0.0.1", 12345),
    }
    req = Request(scope)
    trusted_cidrs = (
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
    )
    assert (
        extract_client_ip(req, trust_proxy_headers=True, trusted_proxy_cidrs=trusted_cidrs)
        == "203.0.113.9"
    )
    # Fail-closed default: empty trusted_proxy_cidrs trusts only loopback, NOT private 10.0.0.1
    assert extract_client_ip(req, trust_proxy_headers=True) == "10.0.0.1"
    assert extract_client_ip(req, trust_proxy_headers=False) == "127.0.0.1"


def test_observability_json_formatter_and_path_bucket() -> None:
    """Verify structured JSON formatting neutralizes newlines and normalizes UUID buckets."""
    uid = uuid4()
    assert normalize_path_bucket(f"/api/v1/hosts/{uid}/snapshots") == "/api/v1/hosts/{id}/snapshots"
    formatter = JsonLogFormatter()
    rec = logging.LogRecord(
        name="hostgrid.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="line1\nforged_entry",
        args=(),
        exc_info=None,
    )
    rec.request_id = "req-123"
    rendered = json.loads(formatter.format(rec))
    assert rendered["message"] == "line1 forged_entry"
    assert rendered["request_id"] == "req-123"


async def test_rate_limit_request_id_and_metrics_endpoints(tmp_path: Path) -> None:
    """Verify 429 rate limiting, X-Request-ID correlation, and /metrics scrape protection."""
    scrape_secret = secrets.token_hex(16)
    bootstrap_pw = f"Obs-{secrets.token_hex(8)}!1"
    limited_settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'hito6_obs.db'}",
        HOSTGRID_BUNDLES_DIR=str(tmp_path / "bundles"),
        HOSTGRID_AUTH_RATE_LIMIT_PER_MIN=3,
        HOSTGRID_METRICS_TOKEN=scrape_secret,
        HOSTGRID_BOOTSTRAP_ADMIN_USERNAME="obs_admin",
        HOSTGRID_BOOTSTRAP_ADMIN_EMAIL="obs@hostgrid.local",
        HOSTGRID_BOOTSTRAP_ADMIN_PASSWORD=bootstrap_pw,
    )
    app = create_app(limited_settings)
    await init_schema(app.state.engine)
    try:
        async with app.state.session_factory() as session:
            from app.services.auth_service import ensure_bootstrap_admin

            await ensure_bootstrap_admin(session, limited_settings)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            health = await client.get("/healthz", headers={"X-Request-ID": "valid_req.1"})
            assert health.status_code == 200
            assert health.headers["x-request-id"] == "valid_req.1"

            bad_id = await client.get("/healthz", headers={"X-Request-ID": "bad id with spaces"})
            assert bad_id.headers["x-request-id"] != "bad id with spaces"

            for _ in range(3):
                attempt = await client.post(
                    "/api/v1/auth/login",
                    json={"username": "obs_admin", "password": "WrongPassword!9"},
                )
                assert attempt.status_code == 401

            blocked = await client.post(
                "/api/v1/auth/login",
                json={"username": "obs_admin", "password": "WrongPassword!9"},
            )
            assert blocked.status_code == 429
            assert blocked.json()["type"] == "urn:hostgrid:error:rate_limited"
            assert int(blocked.headers["retry-after"]) >= 1

            unauth_m = await client.get("/metrics")
            assert unauth_m.status_code == 401
            bad_m = await client.get("/metrics", headers={"Authorization": "Bearer wrong"})
            assert bad_m.status_code == 401
            ok_m = await client.get(
                "/metrics",
                headers={"Authorization": f"Bearer {scrape_secret}"},
            )
            assert ok_m.status_code == 200
            assert "hostgrid_auth_rate_limited_total 1" in ok_m.text
            assert "hostgrid_hosts_total" in ok_m.text
    finally:
        await app.state.engine.dispose()


async def test_ops_authenticated_metrics_and_maintenance_prune(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """Verify /api/v1/ops/metrics and expired token/MFA challenge pruning."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    headers = {"Authorization": f"Bearer {admin_tok}"}

    disabled_scrape = await api_client.get("/metrics")
    assert disabled_scrape.status_code == 404

    ops_metrics = await api_client.get("/api/v1/ops/metrics", headers=headers)
    assert ops_metrics.status_code == 200
    assert "hostgrid_http_requests_total" in ops_metrics.text

    async with app_instance.state.session_factory() as session:
        admin_user = (
            await session.execute(select(User).where(User.username == "admin_u"))
        ).scalar_one()
        now = utc_now()
        session.add_all(
            [
                RevokedToken(
                    jti="expired-jti-1",
                    user_id=admin_user.id,
                    expires_at=now - timedelta(hours=2),
                    reason="logout",
                ),
                RevokedToken(
                    jti="active-jti-1",
                    user_id=admin_user.id,
                    expires_at=now + timedelta(hours=2),
                    reason="logout",
                ),
                MfaChallenge(
                    challenge_hash="a" * 64,
                    user_id=admin_user.id,
                    attempts=0,
                    expires_at=now - timedelta(minutes=10),
                ),
                MfaChallenge(
                    challenge_hash="b" * 64,
                    user_id=admin_user.id,
                    attempts=0,
                    expires_at=now + timedelta(minutes=5),
                ),
            ]
        )
        await session.commit()

    prune = await api_client.post("/api/v1/ops/maintenance/prune", headers=headers)
    assert prune.status_code == 200
    assert prune.json()["pruned_revoked_tokens"] == 1
    assert prune.json()["pruned_mfa_challenges"] == 1

    async with app_instance.state.session_factory() as session:
        remaining_jtis = (await session.execute(select(RevokedToken.jti))).scalars().all()
        assert remaining_jtis == ["active-jti-1"]


async def test_webhook_ssrf_guard_hmac_delivery_rotation_and_lifecycle(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """Verify SSRF validation, Vault-encrypted HMAC-SHA256 webhooks, and auto-dispatch."""
    captured: list[tuple[str, dict[str, str], bytes]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append((str(request.url), dict(request.headers), request.content))
        if request.url.path.endswith("/fail"):
            return httpx.Response(status_code=500, json={"err": "downstream"})
        return httpx.Response(status_code=200, json={"ok": True})

    app_instance.state.webhook_transport = httpx.MockTransport(handler)
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    headers = {"Authorization": f"Bearer {admin_tok}"}
    hmac_secret = "placeholder-webhook-hmac-secret-123456"  # noqa: S105

    for blocked_url in (
        "http://alerts.example.com/hook",
        "https://169.254.169.254/latest/meta-data",
        "https://127.0.0.1:9443/local",
        "https://user:pass@alerts.example.com/creds",
        "https://localhost/hook",
    ):
        bad = await api_client.post(
            "/api/v1/alerts/webhooks",
            headers=headers,
            json={
                "name": "Blocked SSRF",
                "target_url": blocked_url,
                "secret": hmac_secret,
                "events": ["cve.critical_exposed"],
                "is_active": True,
            },
        )
        assert bad.status_code == 422, blocked_url
        assert bad.json()["type"] == "urn:hostgrid:error:webhook_ssrf_blocked"

    ok_wh = await api_client.post(
        "/api/v1/alerts/webhooks",
        headers=headers,
        json={
            "name": "SOC Receiver",
            "target_url": "https://siem.example.com/hostgrid/events",
            "secret": hmac_secret,
            "events": ["cve.critical_exposed", "ops.test"],
            "is_active": True,
        },
    )
    assert ok_wh.status_code == 201
    hook_id = ok_wh.json()["id"]
    assert "secret" not in ok_wh.json()

    # Vault status counts encrypted webhook secret too
    v_status = await api_client.get("/api/v1/vault/status", headers=headers)
    assert v_status.status_code == 200
    assert v_status.json()["protected_secrets_count"] >= 1

    # Explicit test delivery signs body with X-HostGrid-Signature-256
    test_deliv = await api_client.post(
        f"/api/v1/alerts/webhooks/{hook_id}/test",
        headers=headers,
    )
    assert test_deliv.status_code == 200
    assert test_deliv.json()["status"] == "delivered"
    assert test_deliv.json()["http_status"] == 200
    assert len(captured) == 1
    _url, req_hdrs, body = captured[0]
    expected_sig = compute_webhook_signature(
        hmac_secret.encode(),
        req_hdrs["x-hostgrid-timestamp"],
        body,
    )
    assert req_hdrs["x-hostgrid-signature-256"] == expected_sig
    assert req_hdrs["x-hostgrid-event"] == "ops.test"

    # Failing downstream webhook records failed delivery without breaking callers
    fail_wh = await api_client.post(
        "/api/v1/alerts/webhooks",
        headers=headers,
        json={
            "name": "Failing Hook",
            "target_url": "https://siem.example.com/fail",
            "secret": hmac_secret,
            "events": ["ops.test"],
            "is_active": True,
        },
    )
    assert fail_wh.status_code == 201
    fail_deliv = await api_client.post(
        f"/api/v1/alerts/webhooks/{fail_wh.json()['id']}/test",
        headers=headers,
    )
    assert fail_deliv.status_code == 200
    assert fail_deliv.json()["status"] == "failed"
    assert fail_deliv.json()["http_status"] == 500

    deliveries = await api_client.get("/api/v1/alerts/deliveries", headers=headers)
    assert deliveries.status_code == 200
    assert len(deliveries.json()["items"]) == 2

    delete_res = await api_client.delete(
        f"/api/v1/alerts/webhooks/{hook_id}",
        headers=headers,
    )
    assert delete_res.status_code == 204
    listed = await api_client.get("/api/v1/alerts/webhooks", headers=headers)
    assert len(listed.json()["items"]) == 1

    async with app_instance.state.session_factory() as session:
        rows = (await session.execute(select(AlertDelivery))).scalars().all()
        assert len(rows) == 1


def _agentless_alert_payload(hardening_index: int) -> dict[str, object]:
    return {
        "hostname": "srv-alert-01.internal",
        "machine_id_hash": "f" * 64,
        "environment": "prod",
        "collected_at": utc_now().isoformat(),
        "connectivity_mode": "agentless",
        "probe": {
            "os_family": "debian",
            "os_name": "Debian GNU/Linux",
            "os_version": "8",
            "kernel_version": "3.16.0-11-amd64",
            "arch": "amd64",
            "init_system": "sysvinit",
            "capabilities": {},
        },
        "packages": [
            {
                "package_manager": "dpkg",
                "name": "openssh-server",
                "source_package": "openssh",
                "epoch": "1",
                "version": "6.7p1-5+deb8u4",
                "release": "",
                "arch": "amd64",
            }
        ],
        "network": {
            "listening_sockets": [
                {
                    "proto": "tcp",
                    "local_addr": "0.0.0.0",  # noqa: S104
                    "port": 22,
                    "process": "sshd",
                    "pid": 412,
                }
            ]
        },
        "lynis": {
            "executed": True,
            "lynis_version": "3.1.4",
            "report_dat": f"lynis_version=3.1.4\nhardening_index={hardening_index}\n",
        },
    }


async def test_alert_auto_dispatch_on_critical_cve_and_score_drop(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """Verify snapshot ingestion auto-dispatches critical CVE and hardening drop webhooks."""
    events_seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        events_seen.append(request.headers["x-hostgrid-event"])
        return httpx.Response(status_code=202)

    app_instance.state.webhook_transport = httpx.MockTransport(handler)
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    headers = {"Authorization": f"Bearer {admin_tok}"}

    wh = await api_client.post(
        "/api/v1/alerts/webhooks",
        headers=headers,
        json={
            "name": "Posture Hook",
            "target_url": "https://siem.example.com/posture",
            "secret": "placeholder-auto-dispatch-hmac-secret-999",
            "events": ["cve.critical_exposed", "hardening.score_drop"],
            "is_active": True,
        },
    )
    assert wh.status_code == 201

    cves = await api_client.post(
        "/api/v1/cves/sync-feed",
        headers=headers,
        json={
            "advisories": [
                {
                    "cve_id": "CVE-2024-9999",
                    "ecosystem": "Debian:8",
                    "package_name": "openssh",
                    "fixed_version": "1:9.0p1-1",
                    "advisory_status": "affected",
                    "base_severity": "critical",
                    "cvss_score": 9.8,
                    "source_feed": "osv",
                    "summary": "Critical SSH flaw",
                    "references": [],
                }
            ]
        },
    )
    assert cves.status_code == 200

    ingest = await api_client.post(
        "/api/v1/snapshots/import-agentless",
        headers=headers,
        json=_agentless_alert_payload(80),
    )
    assert ingest.status_code == 201
    host_id = ingest.json()["host_id"]
    assert "cve.critical_exposed" in events_seen

    ingest_drop = await api_client.post(
        "/api/v1/snapshots/import-agentless",
        headers=headers,
        json=_agentless_alert_payload(65),
    )
    assert ingest_drop.status_code == 201
    assert "hardening.score_drop" in events_seen

    async with app_instance.state.session_factory() as session:
        hook = (await session.execute(select(AlertWebhook))).scalar_one()
        assert hook.secret_encrypted.startswith("v1:")
        vault = VaultCryptoEnvelope.from_settings(app_instance.state.settings)
        assert vault.envelope_kid(hook.secret_encrypted) == vault.active_kid
        plain = bytes(
            vault.decrypt(
                hook.secret_encrypted,
                scope=str(hook.id),
                purpose=ALERT_WEBHOOK_VAULT_PURPOSE,
            )
        )
        assert plain == b"placeholder-auto-dispatch-hmac-secret-999"
        host = (await session.execute(select(Host).where(Host.id == UUID(host_id)))).scalar_one()
        assert host.hostname == "srv-alert-01.internal"


async def test_rfc9457_trace_id_404_and_bounded_metrics_cardinality(
    api_client: httpx.AsyncClient,
) -> None:
    """Verify trace_id == X-Request-ID, Starlette 404 RFC 9457, and __unmatched__ metrics cap."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    headers = {"Authorization": f"Bearer {admin_tok}"}

    missing = await api_client.get(
        "/api/v1/totally-nonexistent-99182",
        headers={"X-Request-ID": "req-corr-404"},
    )
    assert missing.status_code == 404
    assert missing.headers["content-type"].startswith("application/problem+json")
    assert missing.headers["x-request-id"] == "req-corr-404"
    assert missing.json()["trace_id"] == "req-corr-404"

    unauth = await api_client.get(
        "/api/v1/hosts",
        headers={"X-Request-ID": "req-corr-401"},
    )
    assert unauth.status_code == 401
    assert unauth.json()["trace_id"] == "req-corr-401"

    metrics_resp = await api_client.get("/api/v1/ops/metrics", headers=headers)
    assert metrics_resp.status_code == 200
    body = metrics_resp.text
    assert 'path="__unmatched__"' in body
    assert "totally-nonexistent-99182" not in body
    assert "# HELP hostgrid_hosts_total" in body


async def test_webhook_patch_pagination_real_socket_ssrf_and_timeout(
    tmp_path: Path,
) -> None:
    """Verify webhook PATCH, real SQL pagination counts, *.localhost SSRF, and live TCP timeout."""
    from app.core.security import hash_password
    from app.services.alerts_service import dispatch_alert_event

    async def slow_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(1024)
        await asyncio.sleep(1.2)
        writer.close()

    async def fast_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw = await reader.read(4096)
        assert b"X-HostGrid-Signature-256:" in raw
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
        await writer.drain()
        writer.close()

    slow_srv = await asyncio.start_server(slow_handler, "127.0.0.1", 0)
    fast_srv = await asyncio.start_server(fast_handler, "127.0.0.1", 0)
    slow_port = slow_srv.sockets[0].getsockname()[1]
    fast_port = fast_srv.sockets[0].getsockname()[1]

    settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'wh_live.db'}",
        HOSTGRID_ALLOW_PRIVATE_WEBHOOKS=True,
        HOSTGRID_ALLOW_INSECURE_WEBHOOKS=True,
        HOSTGRID_WEBHOOK_TIMEOUT_SEC=0.5,
    )
    app = create_app(settings)
    await init_schema(app.state.engine)
    admin_pw = f"AdminLive-{secrets.token_hex(6)}!1"
    async with app.state.session_factory() as session:
        session.add(
            User(
                username="wh_admin",
                email="wh_admin@example.local",
                password_hash=hash_password(admin_pw),
                role="admin",
                is_active=True,
            )
        )
        await session.commit()

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            tok = await login_as(client, "wh_admin", admin_pw)
            hdr = {"Authorization": f"Bearer {tok}"}

            # Create two real webhooks (no MockTransport)
            wh_fast = await client.post(
                "/api/v1/alerts/webhooks",
                headers=hdr,
                json={
                    "name": "Fast Socket Hook",
                    "target_url": f"http://127.0.0.1:{fast_port}/ok",
                    "secret": "placeholder-socket-hmac-secret-0123456789",
                    "events": ["ops.test"],
                    "is_active": True,
                },
            )
            assert wh_fast.status_code == 201
            fast_id = wh_fast.json()["id"]

            wh_slow = await client.post(
                "/api/v1/alerts/webhooks",
                headers=hdr,
                json={
                    "name": "Slow Socket Hook",
                    "target_url": f"http://127.0.0.1:{slow_port}/slow",
                    "secret": "placeholder-socket-hmac-secret-9876543210",
                    "events": ["ops.test"],
                    "is_active": True,
                },
            )
            assert wh_slow.status_code == 201
            slow_id = wh_slow.json()["id"]

            # PATCH webhook metadata, secret rotation, and 404 check
            missing_patch = await client.patch(
                f"/api/v1/alerts/webhooks/{uuid4()}",
                headers=hdr,
                json={"name": "Missing Hook"},
            )
            assert missing_patch.status_code == 404

            patched = await client.patch(
                f"/api/v1/alerts/webhooks/{fast_id}",
                headers=hdr,
                json={
                    "name": "Fast Socket Renamed",
                    "secret": "placeholder-rotated-hmac-secret-99887766",
                    "events": ["ops.test", "patch_plan.rolled_back"],
                    "is_active": True,
                },
            )
            assert patched.status_code == 200, patched.text
            assert patched.json()["name"] == "Fast Socket Renamed"
            assert "patch_plan.rolled_back" in patched.json()["events"]

            # Real socket delivery succeeds + real slow socket times out cleanly
            ok_deliv = await client.post(f"/api/v1/alerts/webhooks/{fast_id}/test", headers=hdr)
            assert ok_deliv.status_code == 200
            assert ok_deliv.json()["status"] == "delivered"
            assert ok_deliv.json()["http_status"] == 200

            slow_deliv = await client.post(f"/api/v1/alerts/webhooks/{slow_id}/test", headers=hdr)
            assert slow_deliv.status_code == 200
            assert slow_deliv.json()["status"] == "failed"
            assert slow_deliv.json()["http_status"] is None

            # Real SQL pagination counts on webhooks and deliveries
            wh_page = await client.get("/api/v1/alerts/webhooks?limit=1&offset=0", headers=hdr)
            assert wh_page.status_code == 200
            assert wh_page.json()["total"] == 2
            assert len(wh_page.json()["items"]) == 1

            for _ in range(3):
                await client.post(f"/api/v1/alerts/webhooks/{fast_id}/test", headers=hdr)
            deliv_page = await client.get(
                "/api/v1/alerts/deliveries?limit=2&offset=0", headers=hdr
            )
            assert deliv_page.status_code == 200
            assert deliv_page.json()["total"] == 5
            assert len(deliv_page.json()["items"]) == 2

        # Strict SSRF without MockTransport blocks *.localhost and private DNS resolution
        strict_settings = Settings(
            HOSTGRID_ENV="testing",
            HOSTGRID_JWT_SECRET=settings.hostgrid_jwt_secret,  # qa-secret-fixture-ok
            DATABASE_URL=settings.database_url,
            HOSTGRID_ALLOW_PRIVATE_WEBHOOKS=False,
            HOSTGRID_ALLOW_INSECURE_WEBHOOKS=False,
        )
        async with app.state.session_factory() as session:
            wh_row = (
                await session.execute(select(AlertWebhook).where(AlertWebhook.id == UUID(fast_id)))
            ).scalar_one()
            wh_row.target_url = "https://sub.localhost/hook"
            await session.commit()
            ssrf_res = await dispatch_alert_event(
                session,
                settings=strict_settings,
                event_type="ops.test",
                payload={"check": "sub_localhost"},
                webhook_id=wh_row.id,
                transport=None,
            )
            assert len(ssrf_res) == 1
            assert ssrf_res[0].status == "skipped_ssrf"
    finally:
        slow_srv.close()
        fast_srv.close()
        await slow_srv.wait_closed()
        await fast_srv.wait_closed()
        await app.state.engine.dispose()


async def test_agent_patch_job_result_dispatches_pending_and_rollback_webhooks(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """Verify agent pull results auto-dispatch patch_plan.pending_approval and rolled_back hooks."""
    from app.core.security import sha256_hex

    seen_events: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_events.append(request.headers["x-hostgrid-event"])
        return httpx.Response(status_code=200)

    app_instance.state.webhook_transport = httpx.MockTransport(handler)
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    op_tok = await login_as(api_client, "operator_u", "OperPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    op_hdr = {"Authorization": f"Bearer {op_tok}"}

    wh = await api_client.post(
        "/api/v1/alerts/webhooks",
        headers=admin_hdr,
        json={
            "name": "Patch Hook",
            "target_url": "https://siem.example.com/patch",
            "secret": "placeholder-patch-webhook-hmac-secret-1234",
            "events": ["patch_plan.pending_approval", "patch_plan.rolled_back"],
            "is_active": True,
        },
    )
    assert wh.status_code == 201

    tok = await api_client.post(
        "/api/v1/enrollments/tokens",
        headers=admin_hdr,
        json={"label": "patch-hook-host", "environment": "prod", "ttl_minutes": 30},
    )
    reg = await api_client.post(
        "/api/v1/enrollments/register",
        json={
            "enrollment_token": tok.json()["enrollment_token"],
            "hostname": "srv-patch-hook.internal",
            "machine_id_hash": sha256_hex("srv-patch-hook-machine"),
            "os_family": "debian",
            "os_name": "Debian GNU/Linux",
            "os_version": "12",
            "kernel_version": "6.1.0",
            "arch": "amd64",
            "init_system": "systemd",
            "connectivity_mode": "lan",
        },
    )
    host_id = reg.json()["host_id"]
    agent_hdr = {"Authorization": f"Bearer {reg.json()['agent_credential']}"}

    snap = await api_client.post(
        "/api/v1/snapshots",
        headers=agent_hdr,
        json={
            "host_id": host_id,
            "collected_at": utc_now().isoformat(),
            "agent_version": "0.2.0",
            "connectivity_mode": "lan",
            "probe": {
                "os_family": "debian",
                "os_name": "Debian GNU/Linux",
                "os_version": "12",
                "kernel_version": "6.1.0",
                "arch": "amd64",
                "init_system": "systemd",
                "capabilities": {},
            },
            "repos": {
                "access_ok": True,
                "gpg_verified": True,
                "configured_sources": [],
                "check_detail": "ok",
            },
        },
    )
    assert snap.status_code == 201

    plan = await api_client.post(
        "/api/v1/patching/plans",
        headers={**op_hdr, "Idempotency-Key": str(uuid4())},
        json={
            "title": "Agent Hook Plan",
            "target_host_ids": [host_id],
            "packages": ["openssl"],
            "canary_percent": 100,
            "max_wave_percent": 100,
            "safe_mode_enabled": True,
            "max_failed_hosts": 0,
        },
    )
    assert plan.status_code == 201
    plan_id = plan.json()["id"]

    # 1. Agent reports successful dry-run -> PENDING_APPROVAL webhook must fire
    dr = await api_client.post(
        f"/api/v1/agents/{host_id}/patch-jobs/{plan_id}/result",
        headers=agent_hdr,
        json={
            "mode": "dry_run",
            "succeeded": True,
            "repo_verified": True,
            "planned_changes_count": 1,
            "status": "dry_run_only",
        },
    )
    assert dr.status_code == 200
    assert dr.json()["status"] == "PENDING_APPROVAL"
    assert "patch_plan.pending_approval" in seen_events

    # 2. Admin approves + operator executes canary -> agent reports rollback -> ROLLED_BACK hook
    app_resp = await api_client.post(
        f"/api/v1/patching/plans/{plan_id}/decision",
        headers=admin_hdr,
        json={"decision": "approved", "rationale": "Approved for agent hook verification"},
    )
    assert app_resp.status_code == 200
    exec_resp = await api_client.post(f"/api/v1/patching/plans/{plan_id}/execute", headers=op_hdr)
    assert exec_resp.status_code == 200

    fail_apply = await api_client.post(
        f"/api/v1/agents/{host_id}/patch-jobs/{plan_id}/result",
        headers=agent_hdr,
        json={
            "mode": "apply",
            "succeeded": False,
            "healthy_after_patch": False,
            "rolled_back": True,
            "status": "rolled_back",
            "detail": "service sshd failed post-patch health check",
        },
    )
    assert fail_apply.status_code == 200
    assert fail_apply.json()["status"] == "ROLLED_BACK"
    assert "patch_plan.rolled_back" in seen_events
