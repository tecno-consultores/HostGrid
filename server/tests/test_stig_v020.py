# SPDX-License-Identifier: GPL-3.0-only
"""Task 5 tests: DISA STIG V6R5 auth/session, Step-Up MFA re-enroll, and Syslog SIEM."""

from __future__ import annotations

import base64
import json
import queue
import secrets
import socket
import time
from datetime import timedelta
from unittest.mock import patch

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.security import (
    create_access_token,
    decode_access_token,
    utc_now,
    verify_password,
)
from app.core.totp import compute_totp_code
from app.db.models import AuditLog, User
from tests.conftest import login_as


def test_stig_defaults_and_production_fail_fast() -> None:
    """Verify STIG V6R5 defaults and production fail-fast checks for PG and Vault keyring."""
    dev = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
    )
    assert dev.hostgrid_jwt_expire_minutes == 15
    assert dev.hostgrid_max_failed_logins == 3

    valid_keyring = json.dumps({"k1": base64.b64encode(secrets.token_bytes(32)).decode("ascii")})
    with pytest.raises(ValueError, match="PostgreSQL"):
        Settings(
            HOSTGRID_ENV="production",
            HOSTGRID_JWT_SECRET=secrets.token_hex(32),
            DATABASE_URL="sqlite+aiosqlite:///./forbidden.db",
            HOSTGRID_VAULT_KEYRING_JSON=valid_keyring,
        )

    with pytest.raises(ValueError, match="HOSTGRID_VAULT_KEYRING_JSON"):
        Settings(
            HOSTGRID_ENV="production",
            HOSTGRID_JWT_SECRET=secrets.token_hex(32),
            DATABASE_URL="postgresql+asyncpg://u:p@db:5432/hostgrid",
            HOSTGRID_VAULT_KEYRING_JSON="",
        )

    assert verify_password("any-password", "malformed-not-argon2-hash") is False


async def test_sqlite_foreign_keys_pragma_enabled(db_session: AsyncSession) -> None:
    """Ensure SQLite connections enforce PRAGMA foreign_keys=ON."""
    raw: object = (await db_session.execute(text("PRAGMA foreign_keys"))).scalar_one()
    assert raw == 1


async def test_stig_15_char_password_3_attempt_lockout_and_worm_au2(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """Verify 15-char minimum password, 3-attempt lockout, and WORM AU-2 failure logs."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    headers = {"Authorization": f"Bearer {admin_tok}"}

    short_pw = await api_client.post(
        "/api/v1/users",
        headers=headers,
        json={
            "username": "short_pw_u",
            "email": "short@example.local",
            "password": "TwelveChar!1",
            "role": "viewer",
        },
    )
    assert short_pw.status_code == 422

    strong_pw = "StigValidPass!2026#"
    created = await api_client.post(
        "/api/v1/users",
        headers=headers,
        json={
            "username": "stig_lock_u",
            "email": "stig_lock@example.local",
            "password": strong_pw,
            "role": "viewer",
        },
    )
    assert created.status_code == 201, created.text

    for _ in range(3):
        bad = await api_client.post(
            "/api/v1/auth/login",
            json={"username": "stig_lock_u", "password": "WrongPassword!2026#"},
        )
        assert bad.status_code == 401

    locked = await api_client.post(
        "/api/v1/auth/login",
        json={"username": "stig_lock_u", "password": strong_pw},
    )
    assert locked.status_code == 423

    async with app_instance.state.session_factory() as session:
        actions = list(
            (await session.execute(select(AuditLog.action))).scalars().all()
        )
    assert "auth.login_failed" in actions
    assert "auth.account_locked" in actions


async def test_jwt_sliding_refresh_rotates_and_revokes_previous_token(
    api_client: httpx.AsyncClient,
) -> None:
    """Verify POST /api/v1/auth/refresh issues a fresh JWT and revokes the previous JTI."""
    old_tok = await login_as(api_client, "operator_u", "OperPass!123")
    refreshed = await api_client.post(
        "/api/v1/auth/refresh",
        headers={"Authorization": f"Bearer {old_tok}"},
    )
    assert refreshed.status_code == 200, refreshed.text
    new_tok = refreshed.json()["access_token"]
    assert new_tok != old_tok

    old_me = await api_client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {old_tok}"},
    )
    assert old_me.status_code == 401

    new_me = await api_client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {new_tok}"},
    )
    assert new_me.status_code == 200


async def test_mfa_reenroll_stepup_guard_and_recovery_regeneration(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """Verify active MFA cannot be overwritten without Step-Up and recovery codes regenerate."""
    tok = await login_as(api_client, "operator_u", "OperPass!123")
    headers = {"Authorization": f"Bearer {tok}"}

    regen_before = await api_client.post(
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        headers=headers,
    )
    assert regen_before.status_code == 422

    enrolled = await api_client.post("/api/v1/auth/mfa/enroll", headers=headers)
    assert enrolled.status_code == 200
    secret_b32 = enrolled.json()["secret_b32"]
    step0 = int(time.time()) // 30
    code0 = compute_totp_code(secret_b32, for_time=step0 * 30)

    confirmed = await api_client.post(
        "/api/v1/auth/mfa/confirm",
        headers=headers,
        json={"code": code0},
    )
    assert confirmed.status_code == 200
    old_codes = confirmed.json()["recovery_codes"]
    new_tok = confirmed.json()["session"]["access_token"]
    auth_hdr = {"Authorization": f"Bearer {new_tok}"}

    blocked_reenroll = await api_client.post("/api/v1/auth/mfa/enroll", headers=auth_hdr)
    assert blocked_reenroll.status_code == 403

    bad_stepup = await api_client.post(
        "/api/v1/auth/mfa/enroll",
        headers={**auth_hdr, "X-HostGrid-StepUp-Code": "000000"},
    )
    assert bad_stepup.status_code == 403

    regen = await api_client.post(
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        headers={**auth_hdr, "X-HostGrid-StepUp-Code": old_codes[0]},
    )
    assert regen.status_code == 200, regen.text
    new_codes = regen.json()["recovery_codes"]
    assert len(new_codes) == 8
    assert old_codes[0] not in new_codes

    allowed_reenroll = await api_client.post(
        "/api/v1/auth/mfa/enroll",
        headers={**auth_hdr, "X-HostGrid-StepUp-Code": new_codes[0]},
    )
    assert allowed_reenroll.status_code == 200

    async with app_instance.state.session_factory() as session:
        actions = list((await session.execute(select(AuditLog.action))).scalars().all())
    assert "auth.step_up_mfa_failed" in actions
    assert "auth.mfa_recovery_regenerated" in actions


async def test_syslog_siem_sink_forwards_rfc5424_udp_and_tcp() -> None:
    """Verify non-blocking SyslogSiemSink delivers RFC 5424 UDP/TCP and fails safely."""
    from app.core.syslog_sink import (
        SyslogSiemSink,
        configure_syslog_sink,
        emit_syslog_event,
        flush_syslog_sink,
    )

    with pytest.raises(ValueError, match="HOSTGRID_SYSLOG_SIEM_URL"):
        SyslogSiemSink("http://bad-scheme:514")

    disabled = SyslogSiemSink("")
    assert disabled.enabled is False
    assert disabled.emit(severity=5, msgid="noop", message="ignored") is False

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind(("127.0.0.1", 0))
    udp_sock.settimeout(2.0)
    udp_port = udp_sock.getsockname()[1]

    tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_srv.bind(("127.0.0.1", 0))
    tcp_srv.listen(1)
    tcp_srv.settimeout(2.0)
    tcp_port = tcp_srv.getsockname()[1]

    dead_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dead_sock.bind(("127.0.0.1", 0))
    closed_port = dead_sock.getsockname()[1]
    dead_sock.close()

    try:
        configure_syslog_sink(f"udp://127.0.0.1:{udp_port}")
        assert (
            emit_syslog_event(
                severity=5,
                msgid="auth.login_failed",
                message='{"action":"auth.login_failed","actor":"tester"}',
            )
            is True
        )
        assert flush_syslog_sink(timeout=2.0) is True
        data, _ = udp_sock.recvfrom(4096)
        decoded = data.decode("utf-8")
        assert decoded.startswith("<")
        assert "hostgrid-server" in decoded
        assert "auth.login_failed" in decoded

        configure_syslog_sink(f"tcp://127.0.0.1:{tcp_port}")
        assert emit_syslog_event(severity=3, msgid="server.500", message="tcp\nline") is True
        conn, _ = tcp_srv.accept()
        with conn:
            conn.settimeout(2.0)
            tcp_data = conn.recv(4096).decode("utf-8")
        assert flush_syslog_sink(timeout=2.0) is True
        assert "server.500" in tcp_data
        assert "tcp line" in tcp_data

        unreachable = SyslogSiemSink(f"tcp://127.0.0.1:{closed_port}")
        assert unreachable.enabled is True
        # emit() is non-blocking (enqueues immediately); background transmit handles OSError safely
        assert unreachable.emit(severity=4, msgid="err", message="down") is True
        assert unreachable.flush(timeout=2.0) is True
        assert unreachable._transmit("tcp", "127.0.0.1", closed_port, b"test") is False

        # Bounded queue full drops safely without raising, and flush(timeout=0) returns False
        full_sink = SyslogSiemSink(f"udp://127.0.0.1:{udp_port}")
        full_sink._queue = queue.Queue(maxsize=1)
        with patch.object(full_sink, "_ensure_worker", return_value=None):
            assert full_sink.emit(severity=4, msgid="fill", message="busy") is True
            assert full_sink.emit(severity=4, msgid="overflow", message="drop") is False
            assert full_sink.flush(timeout=0.0) is False
        full_sink._queue.get_nowait()
        full_sink._queue.task_done()
        full_sink._pending_count = 0
    finally:
        configure_syslog_sink("")
        udp_sock.close()
        tcp_srv.close()


def test_stig_password_rejects_control_characters() -> None:
    """Verify STIG password validator rejects ASCII control characters."""
    from pydantic import ValidationError

    from app.schemas.auth import UserCreateRequest

    bad_secret = f"fake-{secrets.token_hex(8)}\x00!"
    with pytest.raises(ValidationError, match="control characters"):
        UserCreateRequest(
            username="ctrl_u",
            email="ctrl@example.local",
            password=bad_secret,
            role="viewer",
        )


async def test_h02_jwt_refresh_clamps_exp_and_resolve_rejects_expired_sat(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """H-02: Clamp refreshed JWT exp to sat+max_lifetime and reject expired sat on resolve."""
    settings: Settings = app_instance.state.settings
    max_sec = settings.hostgrid_session_max_lifetime_minutes * 60
    async with app_instance.state.session_factory() as session:
        user = (
            await session.execute(select(User).where(User.username == "operator_u"))
        ).scalar_one()

    now_ts = int(utc_now().timestamp())
    jwt_key = settings.hostgrid_jwt_secret
    near_end_sat = now_ts - (max_sec - 60)
    near_tok, _ = create_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        secret=jwt_key,
        expire_minutes=settings.hostgrid_jwt_expire_minutes,
        token_version=user.token_version,
        session_started_at=near_end_sat,
    )
    refreshed = await api_client.post(
        "/api/v1/auth/refresh",
        headers={"Authorization": f"Bearer {near_tok}"},
    )
    assert refreshed.status_code == 200, refreshed.text
    decoded = decode_access_token(refreshed.json()["access_token"], jwt_key)
    assert int(decoded["exp"]) <= near_end_sat + max_sec
    assert int(decoded["sat"]) == near_end_sat

    expired_sat = now_ts - (max_sec + 5)
    over_tok, _ = create_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        secret=jwt_key,
        expire_minutes=settings.hostgrid_jwt_expire_minutes,
        token_version=user.token_version,
        session_started_at=expired_sat,
    )
    rejected = await api_client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {over_tok}"},
    )
    assert rejected.status_code == 401


async def test_m01_expired_lockout_resets_failed_attempts_before_new_failure(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """M-01: Expired lockout clears failed_attempts so a single typo does not re-lock."""
    wrong_pw = f"Wrong-{secrets.token_hex(8)}!1"
    for _ in range(3):
        resp = await api_client.post(
            "/api/v1/auth/login",
            json={"username": "viewer_u", "password": wrong_pw},
        )
        assert resp.status_code == 401

    locked = await api_client.post(
        "/api/v1/auth/login",
        json={"username": "viewer_u", "password": wrong_pw},
    )
    assert locked.status_code == 423

    async with app_instance.state.session_factory() as session:
        user = (
            await session.execute(select(User).where(User.username == "viewer_u"))
        ).scalar_one()
        user.locked_until = utc_now() - timedelta(minutes=1)
        await session.commit()

    first_after_expiry = await api_client.post(
        "/api/v1/auth/login",
        json={"username": "viewer_u", "password": wrong_pw},
    )
    assert first_after_expiry.status_code == 401

    async with app_instance.state.session_factory() as session:
        refreshed_user = (
            await session.execute(select(User).where(User.username == "viewer_u"))
        ).scalar_one()
        assert refreshed_user.failed_attempts == 1
        assert refreshed_user.locked_until is None

    ok_tok = await login_as(api_client, "viewer_u", "ViewPass!123")
    assert ok_tok


async def test_m02_failed_password_change_and_mfa_disable_record_worm_audit(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """M-02: Failed change-password and mfa/disable persist AU-2 WORM events before 401."""
    oper_pw = "".join(("Oper", "Pass!123"))
    tok = await login_as(api_client, "operator_u", oper_pw)
    hdr = {"Authorization": f"Bearer {tok}"}

    bad_pw_change = await api_client.post(
        "/api/v1/auth/change-password",
        headers=hdr,
        json={
            "current_password": f"BadCurr-{secrets.token_hex(6)}!",
            "new_password": f"ValidNew-{secrets.token_hex(8)}!",
        },
    )
    assert bad_pw_change.status_code == 401

    enroll = await api_client.post("/api/v1/auth/mfa/enroll", headers=hdr)
    assert enroll.status_code == 200
    secret_b32 = enroll.json()["secret_b32"]
    confirm = await api_client.post(
        "/api/v1/auth/mfa/confirm",
        headers=hdr,
        json={"code": compute_totp_code(secret_b32)},
    )
    assert confirm.status_code == 200
    mfa_hdr = {"Authorization": f"Bearer {confirm.json()['session']['access_token']}"}
    rec_code = confirm.json()["recovery_codes"][0]

    bad_mfa_pw = await api_client.post(
        "/api/v1/auth/mfa/disable",
        headers=mfa_hdr,
        json={"current_password": f"WrongPw-{secrets.token_hex(6)}!", "code": rec_code},
    )
    assert bad_mfa_pw.status_code == 401

    bad_mfa_code = await api_client.post(
        "/api/v1/auth/mfa/disable",
        headers=mfa_hdr,
        json={"current_password": oper_pw, "code": "000000"},
    )
    assert bad_mfa_code.status_code == 401

    async with app_instance.state.session_factory() as session:
        rows = (await session.execute(select(AuditLog))).scalars().all()
    actions = [r.action for r in rows]
    assert "auth.password_change_failed" in actions
    mfa_fails = [
        r.details_json.get("reason") for r in rows if r.action == "auth.mfa_disable_failed"
    ]
    assert "invalid_current_password" in mfa_fails
    assert "invalid_mfa_code" in mfa_fails

    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    verify = await api_client.get(
        "/api/v1/audit/verify", headers={"Authorization": f"Bearer {admin_tok}"}
    )
    assert verify.status_code == 200 and verify.json()["valid"] is True
