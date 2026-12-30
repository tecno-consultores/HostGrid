# SPDX-License-Identifier: GPL-3.0-only
"""Round 3 remediation behavioral tests covering all 2 HIGH + 7 MEDIUM server findings."""

from __future__ import annotations

import asyncio
import ipaddress
import secrets
import socket
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.dialects import postgresql

from app.core.config import Settings
from app.core.errors import DomainError
from app.core.rbac import ActorContext, Role
from app.core.security import create_access_token, sha256_hex, utc_now
from app.db.models import BackgroundJob, RevokedToken, User
from app.main import create_app
from app.schemas.host import FleetRescanResponse
from app.services.alerts_service import (
    _is_ip_blocked,
    _pick_validated_ip,
    _post_signed_payload,
    _resolve_safe_pinned_target,
    validate_webhook_target_url,
)
from app.services.auth_service import _revoke_token_jti, logout_user, refresh_user_session
from app.services.jobs_service import (
    JOB_TYPE_CVE_RESCAN_FLEET,
    JOB_TYPE_RETENTION_PRUNE,
    _release_cancelled_job,
    _select_claimable_job,
    enqueue_background_job,
    process_next_background_job,
)
from app.services.vault_service import rotate_vault_secrets
from tests.conftest import login_as


def _base_probe(
    *,
    os_family: str = "debian",
    os_name: str = "Debian GNU/Linux",
    os_version: str = "12",
) -> dict[str, object]:
    return {
        "os_family": os_family,
        "os_name": os_name,
        "os_version": os_version,
        "kernel_version": "6.1.0-26-amd64",
        "arch": "amd64",
        "init_system": "systemd",
        "capabilities": {},
    }


def _find_by_rule_id(items: list[dict[str, Any]], rule_id: str) -> dict[str, Any]:
    for item in items:
        if item["rule_id"] == rule_id:
            return item
    raise AssertionError(f"Finding with rule_id={rule_id} not found")


def _find_drift_by_fp(items: list[dict[str, Any]], fingerprint: str) -> dict[str, Any]:
    for item in items:
        if item["fingerprint"] == fingerprint:
            return item
    raise AssertionError(f"Drift item with fingerprint={fingerprint} not found")


class _FakeScalarsResult:
    def all(self) -> list[Any]:
        return []


class _FakePgExecuteResult:
    def scalars(self) -> _FakeScalarsResult:
        return _FakeScalarsResult()


class _FakePgVaultSession:
    def __init__(self, dialect: Any, events: list[str]) -> None:
        self._dialect = dialect
        self._events = events

    def get_bind(self) -> Any:
        return SimpleNamespace(dialect=self._dialect)

    async def execute(self, stmt: Any) -> _FakePgExecuteResult:
        self._events.append(str(stmt.compile(dialect=self._dialect)))
        return _FakePgExecuteResult()

    async def commit(self) -> None:
        self._events.append("commit")


@pytest.mark.asyncio
async def test_r3_1_vault_rotate_locks_users_and_webhooks_before_step_up_on_pg(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 1: Pre-lock users and alert_webhooks in ORDER BY id FOR NO KEY UPDATE pre-MFA."""
    from app.services import vault_service as vault_mod

    events: list[str] = []
    dialect_factory: Any = postgresql.dialect
    pg_dialect = dialect_factory()
    pg_sess: Any = _FakePgVaultSession(pg_dialect, events)

    async def _fake_step_up(*_args: object, **_kwargs: object) -> None:
        events.append("require_step_up_mfa")

    async def _fake_audit(*_args: object, **_kwargs: object) -> None:
        events.append("append_audit_log")

    monkeypatch.setattr(vault_mod, "require_step_up_mfa", _fake_step_up)
    monkeypatch.setattr(vault_mod, "append_audit_log", _fake_audit)

    settings = Settings(HOSTGRID_ENV="testing", HOSTGRID_JWT_SECRET=secrets.token_hex(32))
    actor = ActorContext(actor_id=uuid4(), username="pg_admin", role=Role.ADMIN)
    resp = await rotate_vault_secrets(
        pg_sess,
        actor=actor,
        settings=settings,
        step_up_code="123456",
    )
    assert resp.rotated_count == 0
    assert resp.already_current_count == 0
    assert len(events) == 5
    assert "FROM users" in events[0]
    assert "ORDER BY users.id" in events[0]
    assert "FOR NO KEY UPDATE" in events[0]
    assert "FROM alert_webhooks" in events[1]
    assert "ORDER BY alert_webhooks.id" in events[1]
    assert "FOR NO KEY UPDATE" in events[1]
    assert events[2] == "require_step_up_mfa"
    assert events[3] == "append_audit_log"
    assert events[4] == "commit"


async def test_r3_2_webhook_ssrf_blocks_nat64_multicast_and_trailing_dot_fqdns(
    api_client: httpx.AsyncClient,
) -> None:
    """Finding 2: Block NAT64 (64:ff9b::/96), multicast, and trailing-dot localhost/.local."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    hmac_key = f"placeholder-wh-{secrets.token_hex(12)}"

    blocked_urls = (
        "https://[64:ff9b::169.254.169.254]/hook",
        "https://[64:ff9b::127.0.0.1]/hook",
        "https://224.0.0.1/hook",
        "https://[ff02::1]/hook",
        "https://localhost./hook",
        "https://sub.localhost./hook",
        "https://printer.local./hook",
    )
    for blocked_url in blocked_urls:
        resp = await api_client.post(
            "/api/v1/alerts/webhooks",
            headers=admin_hdr,
            json={
                "name": "SSRF Probe",
                "target_url": blocked_url,
                "secret": hmac_key,
                "events": ["ops.test"],
                "is_active": True,
            },
        )
        assert resp.status_code == 422, blocked_url
        assert resp.json()["type"] == "urn:hostgrid:error:webhook_ssrf_blocked"

    assert _is_ip_blocked(ipaddress.ip_address("93.184.216.34")) is False
    assert _is_ip_blocked(ipaddress.ip_address("2606:2800:220:1:248:1893:25c8:1946")) is False
    assert _is_ip_blocked(ipaddress.ip_address("::ffff:127.0.0.1")) is True

    dns_blocked_ips = (
        "64:ff9b::169.254.169.254",
        "64:ff9b::127.0.0.1",
        "224.0.0.1",
        "ff02::1",
    )
    for ip_str in dns_blocked_ips:
        assert _is_ip_blocked(ipaddress.ip_address(ip_str)) is True
        infos = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip_str, 443, 0, 0))]
        with pytest.raises(DomainError) as exc_info:
            _pick_validated_ip(infos, allow_private=False)
        assert exc_info.value.status_code == 422
        assert exc_info.value.error_type == "urn:hostgrid:error:webhook_ssrf_blocked"


async def _deliver_idn_target(
    monkeypatch: pytest.MonkeyPatch,
    *,
    target_url: str,
    expected_ascii_host: str,
    expected_host_header: str,
) -> None:
    dns_queries: list[str] = []
    captured_reqs: list[httpx.Request] = []
    loop = asyncio.get_running_loop()

    async def _fake_getaddrinfo(
        host: str,
        port: int,
        *_args: object,
        **_kwargs: object,
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        dns_queries.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        captured_reqs.append(request)
        return httpx.Response(status_code=200, json={"ok": True})

    monkeypatch.setattr(loop, "getaddrinfo", _fake_getaddrinfo)
    pinned_url, host_header, sni_host = await _resolve_safe_pinned_target(
        target_url,
        allow_private=False,
    )
    assert dns_queries == [expected_ascii_host]
    assert host_header == expected_host_header
    assert sni_host == expected_ascii_host

    status, code, err = await _post_signed_payload(
        request_url=pinned_url,
        host_header=host_header,
        sni_hostname=sni_host,
        event_type="ops.test",
        timestamp="2026-12-30T00:00:00Z",
        signature="sha256=deadbeef",
        body_bytes=b'{"ok":true}',
        timeout_sec=5.0,
        transport=httpx.MockTransport(_mock_handler),
    )
    assert status == "delivered" and code == 200 and err is None
    assert len(captured_reqs) == 1
    req = captured_reqs[0]
    assert req.headers["host"] == expected_host_header
    assert req.extensions["sni_hostname"] == expected_ascii_host.encode("ascii")


async def test_r3_3_idn_webhook_uses_punycode_host_header_and_sni_end_to_end(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 3: Non-ASCII IDN targets deliver with ASCII Punycode Host header and SNI."""
    settings = Settings(HOSTGRID_ENV="testing", HOSTGRID_JWT_SECRET=secrets.token_hex(32))
    cases = (
        ("https://bücher.example/hook", "xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("https://日本語.example/hook", "xn--wgv71a119e.example", "xn--wgv71a119e.example"),
        (
            "https://bücher.example:8443/hook",
            "xn--bcher-kva.example",
            "xn--bcher-kva.example:8443",
        ),
    )
    for url, ascii_host, host_hdr in cases:
        assert validate_webhook_target_url(url, settings=settings) == url
        await _deliver_idn_target(
            monkeypatch,
            target_url=url,
            expected_ascii_host=ascii_host,
            expected_host_header=host_hdr,
        )


async def test_r3_4_eol_import_deduplicates_alias_entries_last_wins(
    api_client: httpx.AsyncClient,
) -> None:
    """Finding 4: Duplicate/alias EOL entries in one import batch deduplicate last-wins (200)."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    resp = await api_client.post(
        "/api/v1/eol/import",
        headers=admin_hdr,
        json={
            "entries": [
                {
                    "os_family": "ubuntu",
                    "os_version": "25.10",
                    "codename": "questing-old",
                    "standard_eol_date": "2026-07-01",
                    "notes": "first-entry",
                },
                {
                    "os_family": "ubuntu",
                    "os_version": "25.10 LTS",
                    "codename": "questing-final",
                    "standard_eol_date": "2026-07-31",
                    "notes": "last-wins-entry",
                },
            ],
            "reevaluate_fleet": False,
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["upserted"] == 1

    catalog = await api_client.get("/api/v1/eol?os_family=ubuntu", headers=admin_hdr)
    assert catalog.status_code == 200
    matches = [item for item in catalog.json()["items"] if item["os_version"] == "25.10"]
    assert len(matches) == 1
    assert matches[0]["codename"] == "questing-final"
    assert matches[0]["standard_eol_date"] == "2026-07-31"
    assert matches[0]["notes"] == "last-wins-entry"


async def test_r3_5_agentless_reingest_omitting_environment_preserves_operator_patch(
    api_client: httpx.AsyncClient,
) -> None:
    """Finding 5: Agentless re-ingest omitting environment keeps patched host.environment."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    machine_hash = sha256_hex(f"r3-agentless-{secrets.token_hex(6)}")
    payload: dict[str, object] = {
        "hostname": "agentless-env-test.internal",
        "machine_id_hash": machine_hash,
        "collected_at": utc_now().isoformat(),
        "agent_version": "agentless-posix-1.0",
        "connectivity_mode": "agentless",
        "probe": _base_probe(),
        "sysctl": {"net.ipv4.ip_forward": "1"},
    }

    first = await api_client.post(
        "/api/v1/snapshots/import-agentless",
        headers=admin_hdr,
        json=payload,
    )
    assert first.status_code == 201, first.text
    host_id = str(first.json()["host_id"])

    initial_host = await api_client.get(f"/api/v1/hosts/{host_id}", headers=admin_hdr)
    assert initial_host.status_code == 200
    assert initial_host.json()["environment"] == "prod"

    patched = await api_client.patch(
        f"/api/v1/hosts/{host_id}",
        headers=admin_hdr,
        json={"environment": "dev"},
    )
    assert patched.status_code == 200
    assert patched.json()["environment"] == "dev"

    second = await api_client.post(
        "/api/v1/snapshots/import-agentless",
        headers=admin_hdr,
        json={**payload, "collected_at": utc_now().isoformat()},
    )
    assert second.status_code == 201, second.text
    snap2_id = str(second.json()["snapshot_id"])

    after_host = await api_client.get(f"/api/v1/hosts/{host_id}", headers=admin_hdr)
    assert after_host.status_code == 200
    assert after_host.json()["environment"] == "dev"

    findings = await api_client.get(
        f"/api/v1/snapshots/{snap2_id}/findings",
        headers=admin_hdr,
    )
    assert findings.status_code == 200
    assert findings.json()["total"] >= 1
    for item in findings.json()["items"]:
        assert "environment:prod(+10)" not in item["contextual_factors"]


async def test_r3_6_cve_rescan_progress_extends_lease_and_completion_clears_locked_at(
    app_instance: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 6: _update_progress extends locked_at lease; completion clears locked_at."""
    async with app_instance.state.session_factory() as session:
        queued = await enqueue_background_job(
            session,
            job_type=JOB_TYPE_CVE_RESCAN_FLEET,
            payload={"actor_username": "lease-tester"},
            actor_id=None,
        )
        job_id = UUID(str(queued.id))

    lease_checks: dict[str, bool] = {}

    async def _fake_rescan(
        session: Any,
        *,
        actor_id: UUID | None,
        actor_username: str,
        commit_per_batch: bool = False,
        on_progress: Any = None,
    ) -> FleetRescanResponse:
        del actor_id, actor_username
        assert commit_per_batch is True
        assert on_progress is not None
        row = (
            await session.execute(select(BackgroundJob).where(BackgroundJob.id == job_id))
        ).scalar_one()
        row.locked_at = utc_now() - timedelta(seconds=1200)
        await session.commit()

        async with app_instance.state.session_factory() as check_before:
            stale = await _select_claimable_job(check_before, now=utc_now())
            lease_checks["claimable_before_progress"] = stale is not None and stale.id == job_id

        await on_progress(1, 2)
        await session.commit()

        async with app_instance.state.session_factory() as check_after:
            refreshed = await _select_claimable_job(check_after, now=utc_now())
            lease_checks["claimable_after_progress"] = refreshed is not None

        return FleetRescanResponse(
            hosts_rescanned=1,
            total_cve_matches=0,
            critical_matches=0,
            high_matches=0,
        )

    monkeypatch.setattr("app.services.jobs_service.rescan_fleet_cves_batched", _fake_rescan)

    async with app_instance.state.session_factory() as session:
        ran = await process_next_background_job(
            session,
            settings=app_instance.state.settings,
            worker_id="lease-worker-1",
        )
    assert ran is True
    assert lease_checks["claimable_before_progress"] is True
    assert lease_checks["claimable_after_progress"] is False

    async with app_instance.state.session_factory() as session:
        done_row = (
            await session.execute(select(BackgroundJob).where(BackgroundJob.id == job_id))
        ).scalar_one()
    assert done_row.status == "completed"
    assert done_row.progress_current == 1
    assert done_row.progress_total == 2
    assert done_row.locked_by is None
    assert done_row.locked_at is None
    assert done_row.finished_at is not None


async def test_r3_7_cancelled_job_releases_immediately_without_penalty(
    app_instance: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 7a: Cancelling process_next_background_job releases lock and resets pending."""
    async with app_instance.state.session_factory() as session:
        queued = await enqueue_background_job(
            session,
            job_type=JOB_TYPE_RETENTION_PRUNE,
            payload={"actor_username": "cancel-tester"},
            actor_id=None,
            max_attempts=3,
        )
        job_id = UUID(str(queued.id))

    started = asyncio.Event()
    blocker = asyncio.Event()

    async def _blocking_handler(*_args: object, **_kwargs: object) -> dict[str, Any]:
        started.set()
        await blocker.wait()
        return {}

    monkeypatch.setattr("app.services.jobs_service._execute_job_handler", _blocking_handler)

    async with app_instance.state.session_factory() as session:
        task = asyncio.create_task(
            process_next_background_job(
                session,
                settings=app_instance.state.settings,
                worker_id="cancel-worker-1",
            )
        )
        await started.wait()

        async with app_instance.state.session_factory() as mid_sess:
            running_row = (
                await mid_sess.execute(select(BackgroundJob).where(BackgroundJob.id == job_id))
            ).scalar_one()
        assert running_row.status == "running"
        assert running_row.attempts == 1
        assert running_row.locked_by == "cancel-worker-1"
        assert running_row.locked_at is not None

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    async with app_instance.state.session_factory() as session:
        released_row = (
            await session.execute(select(BackgroundJob).where(BackgroundJob.id == job_id))
        ).scalar_one()
        assert released_row.status == "pending"
        assert released_row.attempts == 0
        assert released_row.locked_by is None
        assert released_row.locked_at is None

        missing_job = BackgroundJob(id=uuid4(), job_type=JOB_TYPE_RETENTION_PRUNE)
        await _release_cancelled_job(session, missing_job)


async def _run_lifespan_worker_case(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    db_name: str,
    ignore_stop: bool,
) -> tuple[bool, bool]:
    started = asyncio.Event()
    never = asyncio.Event()
    finished_gracefully = False
    was_cancelled = False

    async def _fake_worker_loop(
        _session_factory: object,
        *,
        stop_event: asyncio.Event,
        **_kwargs: object,
    ) -> None:
        nonlocal finished_gracefully, was_cancelled
        started.set()
        try:
            if ignore_stop:
                await never.wait()
            await stop_event.wait()
            await asyncio.sleep(0.01)
            finished_gracefully = True
        except asyncio.CancelledError:
            was_cancelled = True
            raise

    monkeypatch.setattr("app.main.run_worker_loop", _fake_worker_loop)
    settings = Settings(
        HOSTGRID_ENV="development",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / db_name}",
        HOSTGRID_BUNDLES_DIR=str(tmp_path / f"{db_name}_bundles"),
        HOSTGRID_CVE_CACHE_DIR=str(tmp_path / f"{db_name}_cve"),
        HOSTGRID_ENABLE_EMBEDDED_WORKER=True,
    )
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        await started.wait()
    return finished_gracefully, was_cancelled


async def test_r3_7_lifespan_shutdown_grace_waits_then_cancels_on_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding 7b: Lifespan awaits cooperative worker exit before falling back to cancel."""
    graceful_done, graceful_cancelled = await _run_lifespan_worker_case(
        tmp_path,
        monkeypatch,
        db_name="grace_ok.db",
        ignore_stop=False,
    )
    assert graceful_done is True
    assert graceful_cancelled is False

    monkeypatch.setattr("app.main._EMBEDDED_WORKER_SHUTDOWN_TIMEOUT_SEC", 0.05)
    stuck_done, stuck_cancelled = await _run_lifespan_worker_case(
        tmp_path,
        monkeypatch,
        db_name="grace_timeout.db",
        ignore_stop=True,
    )
    assert stuck_done is False
    assert stuck_cancelled is True


async def test_r3_8_concurrent_revoke_jti_integrity_error_returns_401_refresh_and_200_logout(
    app_instance: FastAPI,
) -> None:
    """Finding 8a: Duplicate RevokedToken IntegrityError -> 401 refresh, idempotent 200 logout."""
    settings = app_instance.state.settings
    async with app_instance.state.session_factory() as session:
        user = (await session.execute(select(User).where(User.username == "admin_u"))).scalar_one()
        actor = ActorContext(actor_id=user.id, username=user.username, role=Role.ADMIN)
        raw_token, _ = create_access_token(
            user_id=user.id,
            username=user.username,
            role=user.role,
            secret=settings.hostgrid_jwt_secret,  # secret-scan-ignore
            expire_minutes=15,
            token_version=user.token_version,
        )
        first_logout = await logout_user(
            session,
            settings=settings,
            user=user,
            actor=actor,
            raw_token=raw_token,
        )
        assert first_logout.revoked_at

    # Second concurrent refresh with same JTI hits PK IntegrityError -> clean 401
    async with app_instance.state.session_factory() as session:
        user = (await session.execute(select(User).where(User.username == "admin_u"))).scalar_one()
        actor = ActorContext(actor_id=user.id, username=user.username, role=Role.ADMIN)
        with pytest.raises(DomainError) as exc_info:
            await refresh_user_session(
                session,
                settings=settings,
                user=user,
                actor=actor,
                raw_token=raw_token,
            )
        assert exc_info.value.status_code == 401
        assert exc_info.value.error_type == "urn:hostgrid:error:auth"

    # Second concurrent logout with same JTI hits PK IntegrityError -> idempotent 200
    async with app_instance.state.session_factory() as session:
        user = (await session.execute(select(User).where(User.username == "admin_u"))).scalar_one()
        actor = ActorContext(actor_id=user.id, username=user.username, role=Role.ADMIN)
        second_logout = await logout_user(
            session,
            settings=settings,
            user=user,
            actor=actor,
            raw_token=raw_token,
        )
        assert second_logout.revoked_at
        revoked_count = int(
            (await session.execute(select(func.count(RevokedToken.jti)))).scalar_one()
        )
        assert revoked_count == 1

        no_jti_token = jwt.encode(
            {
                "sub": str(user.id),
                "exp": int((utc_now() + timedelta(minutes=5)).timestamp()),
            },
            settings.hostgrid_jwt_secret,
            algorithm="HS256",
        )
        empty_jti, _, newly = await _revoke_token_jti(
            session,
            settings=settings,
            user_id=user.id,
            raw_token=no_jti_token,
            reason="logout",
        )
        assert empty_jti == ""
        assert newly is True


async def test_r3_9_patch_host_environment_rescores_eol_findings_and_updates_drift(
    api_client: httpx.AsyncClient,
) -> None:
    """Finding 9: PATCH /hosts/{id} environment rescores eol_engine findings and snapshot drift."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    machine_hash = sha256_hex(f"r3-eol-drift-{secrets.token_hex(6)}")

    ingested = await api_client.post(
        "/api/v1/snapshots/import-agentless",
        headers=admin_hdr,
        json={
            "hostname": "eol-env-drift.internal",
            "machine_id_hash": machine_hash,
            "environment": "dev",
            "collected_at": utc_now().isoformat(),
            "agent_version": "agentless-posix-1.0",
            "connectivity_mode": "agentless",
            "probe": _base_probe(os_family="debian", os_name="Debian GNU/Linux", os_version="10"),
            "sysctl": {"kernel.randomize_va_space": "0"},
        },
    )
    assert ingested.status_code == 201, ingested.text
    host_id = str(ingested.json()["host_id"])
    snap_id = str(ingested.json()["snapshot_id"])

    before_findings = (
        await api_client.get(f"/api/v1/snapshots/{snap_id}/findings", headers=admin_hdr)
    ).json()["items"]
    eol_before = _find_by_rule_id(before_findings, "OS_EOL")
    aslr_before = _find_by_rule_id(before_findings, "SYSCTL_KERNEL_RANDOMIZE_VA_SPACE")
    assert eol_before["contextual_score"] == 97.0
    assert "environment:prod(+10)" not in eol_before["contextual_factors"]
    assert aslr_before["severity"] == "high"
    assert aslr_before["contextual_score"] == 80.0

    drift_before = (
        await api_client.get(f"/api/v1/snapshots/{snap_id}/drift", headers=admin_hdr)
    ).json()["items"]
    assert _find_drift_by_fp(drift_before, aslr_before["fingerprint"])["severity"] == "high"

    # Flip environment dev -> prod: eol_engine rescores (+10) & ASLR crosses high -> critical
    to_prod = await api_client.patch(
        f"/api/v1/hosts/{host_id}",
        headers=admin_hdr,
        json={"environment": "prod"},
    )
    assert to_prod.status_code == 200

    prod_findings = (
        await api_client.get(f"/api/v1/snapshots/{snap_id}/findings", headers=admin_hdr)
    ).json()["items"]
    eol_prod = _find_by_rule_id(prod_findings, "OS_EOL")
    aslr_prod = _find_by_rule_id(prod_findings, "SYSCTL_KERNEL_RANDOMIZE_VA_SPACE")
    assert eol_prod["contextual_score"] == 100.0
    assert "environment:prod(+10)" in eol_prod["contextual_factors"]
    assert aslr_prod["severity"] == "critical"
    assert aslr_prod["contextual_score"] == 90.0

    drift_prod = (
        await api_client.get(f"/api/v1/snapshots/{snap_id}/drift", headers=admin_hdr)
    ).json()["items"]
    assert _find_drift_by_fp(drift_prod, aslr_prod["fingerprint"])["severity"] == "critical"

    # Flip back prod -> dev: both eol_engine finding and drift severity revert cleanly
    to_dev = await api_client.patch(
        f"/api/v1/hosts/{host_id}",
        headers=admin_hdr,
        json={"environment": "dev"},
    )
    assert to_dev.status_code == 200

    dev_findings = (
        await api_client.get(f"/api/v1/snapshots/{snap_id}/findings", headers=admin_hdr)
    ).json()["items"]
    eol_dev = _find_by_rule_id(dev_findings, "OS_EOL")
    assert eol_dev["contextual_score"] == 97.0
    assert "environment:prod(+10)" not in eol_dev["contextual_factors"]

    drift_dev = (
        await api_client.get(f"/api/v1/snapshots/{snap_id}/drift", headers=admin_hdr)
    ).json()["items"]
    assert _find_drift_by_fp(drift_dev, aslr_before["fingerprint"])["severity"] == "high"
