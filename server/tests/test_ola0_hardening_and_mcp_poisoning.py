# SPDX-License-Identifier: GPL-3.0-only
"""Ola 0 adversarial security tests (SEG-11..13, CONS-08..11, CONS-20/26/27) & Mode 1 MCP Gate."""

from __future__ import annotations

import asyncio
import base64
import importlib
import io
import ipaddress
import re
import secrets
import socket
import sys
import tarfile
import threading
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import httpx
import pytest
from fastapi import FastAPI, Request
from pydantic import ValidationError
from sqlalchemy import update

from app.core.config import Settings
from app.core.errors import DomainError
from app.core.rate_limit import extract_client_ip, is_trusted_proxy_peer
from app.core.security import create_access_token, hash_password
from app.core.syslog_sink import (
    SyslogSiemSink,
    configure_syslog_sink,
    emit_syslog_event,
    flush_syslog_sink,
)
from app.db.base import create_engine_and_sessionmaker
from app.db.models import AuditLog, User
from app.db.role_bootstrap import (
    _run_from_env,
    build_role_bootstrap_statements,
    provision_runtime_pg_role,
    validate_pg_role_name,
)
from app.db.schema import init_schema
from app.main import _is_https_request, create_app
from app.mcp.tools import MCP_TOOLS
from app.services.alerts_service import _is_ip_blocked
from app.services.artifacts.tool_bundles import (
    MAX_TAR_MEMBERS,
    _validate_provided_signature,
    _validate_tool_tarball,
)
from app.services.auth_service import refresh_user_session
from app.services.cve.ecosystems import resolve_ecosystem
from app.services.worm import append_audit_log, verify_audit_chain
from tests.conftest import login_as


def _make_tar_gz(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _fake_request(
    *,
    client_host: str,
    headers: dict[str, str],
    scheme: str = "http",
    settings: Settings | None = None,
) -> Request:
    app_state = SimpleNamespace(settings=settings)
    fake: Any = SimpleNamespace(
        client=SimpleNamespace(host=client_host),
        headers={k.lower(): v for k, v in headers.items()},
        url=SimpleNamespace(scheme=scheme),
        app=SimpleNamespace(state=app_state),
    )
    return cast(Request, fake)


def test_seg12_tool_bundle_fail_closed_ed25519_and_decompression_budget(tmp_path: Path) -> None:
    """REQ-004 SEG-12: Reject Ed25519 signature when PUBKEY is unset and block gzip/member bombs."""
    unconfigured = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'tb.db'}",
        HOSTGRID_BUNDLE_SIGNING_PUBKEY_B64="",
    )
    fake_sig = base64.b64encode(b"\x01" * 64).decode("ascii")
    with pytest.raises(DomainError) as exc_info:
        _validate_provided_signature(unconfigured, b"manifest", fake_sig)
    assert exc_info.value.status_code == 422
    assert "signing_key_unconfigured" in exc_info.value.error_type

    # Uncompressed budget exceeded (simulating gzip-bomb with 128 KiB zeroes against 32 KiB cap)
    bomb_tgz = _make_tar_gz([("zero.bin", b"\x00" * (128 * 1024))])
    with pytest.raises(DomainError) as bomb_exc:
        _validate_tool_tarball(bomb_tgz, max_uncompressed_bytes=32 * 1024)
    assert bomb_exc.value.status_code == 422
    assert "decompression_limit" in bomb_exc.value.error_type

    # Excessive archive member count rejected
    many_tgz = _make_tar_gz([(f"f{i}.txt", b"a") for i in range(MAX_TAR_MEMBERS + 1)])
    with pytest.raises(DomainError) as count_exc:
        _validate_tool_tarball(many_tgz, max_uncompressed_bytes=10 * 1024 * 1024)
    assert count_exc.value.status_code == 422


def test_seg13_ssrf_blocks_cgnat_alibaba_metadata_and_ipv4_mapped_ipv6() -> None:
    """REQ-005 SEG-13: _is_ip_blocked uses not is_global + ipv4_mapped unwrapping."""
    for blocked in (
        "100.64.0.1",
        "100.100.100.200",
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "::ffff:100.64.1.2",
        "198.18.0.1",
        "127.0.0.1",
        "10.0.0.1",
        "fc00::1",
        "fe80::1",
    ):
        assert _is_ip_blocked(ipaddress.ip_address(blocked)) is True, blocked
    assert _is_ip_blocked(ipaddress.ip_address("93.184.216.34")) is False
    assert _is_ip_blocked(ipaddress.ip_address("2606:2800:220:1:248:1893:25c8:1946")) is False


def test_seg11_xff_rightmost_untrusted_hop_and_https_proto_guard(tmp_path: Path) -> None:
    """REQ-003 SEG-11: Ignore spoofed leftmost XFF and untrusted X-Forwarded-Proto headers."""
    cidrs = (ipaddress.ip_network("10.0.0.0/8"),)
    assert is_trusted_proxy_peer("10.1.2.3", cidrs) is True
    assert is_trusted_proxy_peer("198.51.100.5", cidrs) is False
    assert is_trusted_proxy_peer("not-an-ip", cidrs) is False

    # Trusted proxy peer: walk right-to-left skipping trusted 10.x hops -> real client 198.51.100.7
    proxied = _fake_request(
        client_host="10.0.0.2",
        headers={"x-forwarded-for": "203.0.113.5, 198.51.100.7, 10.0.0.1"},
    )
    assert (
        extract_client_ip(proxied, trust_proxy_headers=True, trusted_proxy_cidrs=cidrs)
        == "198.51.100.7"
    )

    # Direct untrusted attacker spoofing X-Forwarded-For -> ignored, returns peer IP
    spoofed = _fake_request(
        client_host="198.51.100.99",
        headers={"x-forwarded-for": "1.2.3.4"},
    )
    assert (
        extract_client_ip(spoofed, trust_proxy_headers=True, trusted_proxy_cidrs=cidrs)
        == "198.51.100.99"
    )

    # X-Forwarded-Proto ignored when trust_proxy_headers=False or peer untrusted
    no_trust = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'p1.db'}",
        HOSTGRID_TRUST_PROXY_HEADERS=False,
    )
    req_untrusted = _fake_request(
        client_host="10.0.0.2",
        headers={"x-forwarded-proto": "https"},
        settings=no_trust,
    )
    assert _is_https_request(req_untrusted) is False

    with_trust = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'p2.db'}",
        HOSTGRID_TRUST_PROXY_HEADERS=True,
        HOSTGRID_TRUSTED_PROXY_CIDRS="10.0.0.0/8",
    )
    req_trusted = _fake_request(
        client_host="10.0.0.2",
        headers={"x-forwarded-proto": "https"},
        settings=with_trust,
    )
    assert _is_https_request(req_trusted) is True


def test_cons08_09_ha_config_fail_fast_cors_wildcard_and_role_bootstrap(tmp_path: Path) -> None:
    """REQ-001 REQ-002 REQ-003: Fail-fast multi-worker limiter, CORS wildcard & prod HMAC."""
    with pytest.raises(ValidationError, match="HOSTGRID_RATE_LIMIT_BACKEND=postgres"):
        Settings(
            HOSTGRID_ENV="testing",
            HOSTGRID_JWT_SECRET=secrets.token_hex(32),
            DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'ha.db'}",
            HOSTGRID_UVICORN_WORKERS=2,
            HOSTGRID_RATE_LIMIT_BACKEND="memory",
        )

    with pytest.raises(ValidationError, match="Wildcard"):
        Settings(
            HOSTGRID_ENV="testing",
            HOSTGRID_JWT_SECRET=secrets.token_hex(32),
            DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'cors.db'}",
            HOSTGRID_CORS_ORIGINS="*",
        )

    with pytest.raises(ValidationError, match="HOSTGRID_AUDIT_HMAC_KEY"):
        Settings(
            HOSTGRID_ENV="production",
            HOSTGRID_JWT_SECRET=secrets.token_hex(32),
            DATABASE_URL="postgresql+asyncpg://hostgrid_app:pw@db:5432/hostgrid",
            HOSTGRID_VAULT_KEYRING_JSON='{"k1":"' + base64.b64encode(b"A" * 32).decode() + '"}',
            HOSTGRID_AUDIT_HMAC_KEY="",
        )

    stmts = build_role_bootstrap_statements("hostgrid_app", secrets.token_hex(16))
    joined = "\n".join(stmts)
    assert "NOSUPERUSER" in joined
    assert "NOBYPASSRLS" in joined
    assert "REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs FROM hostgrid_app" in joined
    assert (
        "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE alembic_version FROM hostgrid_app"
        in joined
    )
    with pytest.raises(ValueError, match="NUL"):
        build_role_bootstrap_statements("hostgrid_app", "valid-password-\x00-123456")
    with pytest.raises(ValueError, match="at least 16"):
        build_role_bootstrap_statements("hostgrid_app", "short-pw")
    with pytest.raises(ValueError, match="Invalid PostgreSQL"):
        validate_pg_role_name("bad;DROP TABLE")


@pytest.mark.asyncio
async def test_worm_hmac_chain_and_role_bootstrap_sqlite_noop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CONS-09: Verify WORM HMAC-SHA256 detects wrong key and row tampering."""
    hmac_key = secrets.token_hex(24)
    monkeypatch.setenv("HOSTGRID_AUDIT_HMAC_KEY", hmac_key)
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'worm_hmac.db'}"
    engine, factory = create_engine_and_sessionmaker(db_url)
    await init_schema(engine)
    try:
        noop = await provision_runtime_pg_role(engine, role_name="hostgrid_app", password="x" * 20)
        assert noop is False
        async with factory() as session:
            await append_audit_log(
                session,
                actor_id=None,
                actor_username="admin",
                action="auth.login",
                resource_type="user",
                resource_id="u1",
            )
            await session.commit()
            ok = await verify_audit_chain(session, hmac_key=hmac_key)
            assert ok.valid is True
            assert ok.checked_records == 1

            wrong_key = await verify_audit_chain(session, hmac_key="wrong-" + hmac_key)
            assert wrong_key.valid is False
            assert wrong_key.broken_at_seq_num == 1

            await session.execute(
                update(AuditLog).where(AuditLog.seq_num == 1).values(action="tampered")
            )
            await session.commit()
            tampered = await verify_audit_chain(session, hmac_key=hmac_key)
            assert tampered.valid is False
            assert tampered.broken_at_seq_num == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_cons27_absolute_session_lifetime_rejects_refresh(tmp_path: Path) -> None:
    """CONS-27: Refreshing a token beyond absolute session max lifetime fails closed with 401."""
    settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'sess.db'}",
        HOSTGRID_SESSION_MAX_LIFETIME_MINUTES=15,
    )
    engine, factory = create_engine_and_sessionmaker(settings.database_url)
    await init_schema(engine)
    try:
        async with factory() as session:
            user = User(
                username="admin_abs",
                email="abs@example.local",
                password_hash=secrets.token_hex(16),
                role="admin",
                is_active=True,
            )
            session.add(user)
            await session.flush()
            old_sat = int(datetime.now(UTC).timestamp()) - (20 * 60)
            sig_key = settings.hostgrid_jwt_secret
            tok, _ = create_access_token(
                user_id=user.id,
                username=user.username,
                role=user.role,
                secret=sig_key,
                expire_minutes=15,
                session_started_at=old_sat,
            )
            from app.core.rbac import ActorContext, Role

            actor = ActorContext(actor_id=user.id, username=user.username, role=Role.ADMIN)
            with pytest.raises(DomainError) as exc_info:
                await refresh_user_session(
                    session, settings=settings, user=user, actor=actor, raw_token=tok
                )
            assert exc_info.value.status_code == 401
    finally:
        await engine.dispose()


def test_cons20_26_and_mode1_mcp_tool_poisoning_gate() -> None:
    """REQ-006 REQ-007: Acyclic ecosystem, fast Condition flush & Mode 1 MCP tool-poisoning."""
    assert resolve_ecosystem("Red Hat", "9.4") == "RedHat:9"

    sink = SyslogSiemSink()
    start = time.monotonic()
    assert sink.flush(timeout=1.0) is True
    assert (time.monotonic() - start) < 0.05

    forbidden_unicode = re.compile(r"[\u202A-\u202E\u2066-\u2069\u061C\u200B-\u200F\uFEFF]")
    poisoning = re.compile(r"(ignore previous instructions|<system>|exfiltrate|curl\s+http)", re.I)
    assert len(MCP_TOOLS) >= 9
    for spec in MCP_TOOLS:
        assert not forbidden_unicode.search(spec.description), f"BiDi/invisible in {spec.name}"
        assert not poisoning.search(spec.description), f"Poisoning phrase in {spec.name}"
        assert len(spec.description.strip()) > 10


def test_req003_fail_closed_lan_xff_ipv4_mapped_and_rightmost_proto(tmp_path: Path) -> None:
    """REQ-003: Fail closed on LAN XFF, unwrap ::ffff: peers, rightmost XFF/X-Forwarded-Proto."""
    # Empty trusted_proxy_cidrs trusts ONLY loopback, never private LAN peers
    assert is_trusted_proxy_peer("127.0.0.1", ()) is True
    assert is_trusted_proxy_peer("::1", ()) is True
    assert is_trusted_proxy_peer("::ffff:127.0.0.1", ()) is True
    assert is_trusted_proxy_peer("10.0.0.2", ()) is False
    assert is_trusted_proxy_peer("192.168.1.50", ()) is False
    assert is_trusted_proxy_peer("::ffff:10.0.0.2", ()) is False

    lan_spoof = _fake_request(
        client_host="10.0.0.2",
        headers={"x-forwarded-for": "1.2.3.4"},
    )
    assert extract_client_ip(lan_spoof, trust_proxy_headers=True, trusted_proxy_cidrs=()) == (
        "10.0.0.2"
    )

    # L-05: Direct IPv4-mapped IPv6 peer normalizes to IPv4, and missing client falls back cleanly
    v4mapped_direct = _fake_request(client_host="::ffff:203.0.113.10", headers={})
    assert extract_client_ip(v4mapped_direct, trust_proxy_headers=False) == "203.0.113.10"
    no_client_req = SimpleNamespace(client=None, headers={})
    assert (
        extract_client_ip(no_client_req, trust_proxy_headers=False)  # type: ignore[arg-type]
        == "unknown"
    )

    # IPv4-mapped IPv6 peer matches IPv4 CIDR when explicitly trusted
    cidrs = (ipaddress.ip_network("10.0.0.0/8"),)
    assert is_trusted_proxy_peer("::ffff:10.0.0.2", cidrs) is True
    v4mapped_req = _fake_request(
        client_host="::ffff:10.0.0.2",
        headers={"x-forwarded-for": "203.0.113.5, 198.51.100.7, ::ffff:10.0.0.1"},
    )
    assert (
        extract_client_ip(v4mapped_req, trust_proxy_headers=True, trusted_proxy_cidrs=cidrs)
        == "198.51.100.7"
    )

    # When all XFF hops are trusted, return rightmost hop (not spoofable leftmost hops[0])
    all_trusted = _fake_request(
        client_host="10.0.0.2",
        headers={"x-forwarded-for": "10.9.9.9, 10.0.0.1"},
    )
    assert (
        extract_client_ip(all_trusted, trust_proxy_headers=True, trusted_proxy_cidrs=cidrs)
        == "10.0.0.1"
    )

    # X-Forwarded-Proto inspects rightmost hop (rejecting spoofed "https, http")
    trust_settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'proto.db'}",
        HOSTGRID_TRUST_PROXY_HEADERS=True,
        HOSTGRID_TRUSTED_PROXY_CIDRS="10.0.0.0/8",
    )
    spoofed_proto = _fake_request(
        client_host="::ffff:10.0.0.2",
        headers={"x-forwarded-proto": "https, http"},
        settings=trust_settings,
    )
    assert _is_https_request(spoofed_proto) is False

    real_https_proto = _fake_request(
        client_host="::ffff:10.0.0.2",
        headers={"x-forwarded-proto": "http, https"},
        settings=trust_settings,
    )
    assert _is_https_request(real_https_proto) is True

    empty_cidr_settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'proto_lan.db'}",
        HOSTGRID_TRUST_PROXY_HEADERS=True,
        HOSTGRID_TRUSTED_PROXY_CIDRS="",
    )
    lan_proto = _fake_request(
        client_host="10.0.0.2",
        headers={"x-forwarded-proto": "https"},
        settings=empty_cidr_settings,
    )
    assert _is_https_request(lan_proto) is False


async def _call_audit_and_mcp_verify(
    app: FastAPI,
    *,
    username: str,
    password: str,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://wormtest",
    ) as client:
        tok = await login_as(client, username, password)
        hdr = {"Authorization": f"Bearer {tok}"}
        api_resp = await client.get("/api/v1/audit/verify", headers=hdr)
        assert api_resp.status_code == 200, api_resp.text
        mcp_resp = await client.post(
            "/api/v1/mcp",
            headers=hdr,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "verify_worm_audit", "arguments": {}},
            },
        )
        assert mcp_resp.status_code == 200, mcp_resp.text
        tools_resp = await client.post(
            "/api/v1/mcp",
            headers=hdr,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        assert tools_resp.status_code == 200, tools_resp.text
        return (
            cast(dict[str, Any], api_resp.json()),
            cast(dict[str, Any], mcp_resp.json()["result"]["structuredContent"]),
            cast(list[dict[str, Any]], tools_resp.json()["result"]["tools"]),
        )


async def _seed_hmac_test_admin(app: FastAPI, username: str, password: str) -> None:
    await init_schema(app.state.engine)
    async with app.state.session_factory() as session:
        session.add(
            User(
                username=username,
                email=f"{username}@hostgrid.local",
                password_hash=hash_password(password),
                role="admin",
                is_active=True,
            )
        )
        await session.commit()


@pytest.mark.asyncio
async def test_req002_worm_hmac_settings_api_and_mcp_split_brain_fixed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-002: Settings HOSTGRID_AUDIT_HMAC_KEY binds WORM API & MCP without os.environ."""
    monkeypatch.delenv("HOSTGRID_AUDIT_HMAC_KEY", raising=False)
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'worm_settings.db'}"
    jwt_secret = secrets.token_hex(32)
    hmac_key = secrets.token_hex(24)
    admin_pw = f"WormAdm-{secrets.token_hex(6)}!1"

    app_ok = create_app(
        Settings(
            HOSTGRID_ENV="testing",
            HOSTGRID_JWT_SECRET=jwt_secret,
            DATABASE_URL=db_url,
            HOSTGRID_AUDIT_HMAC_KEY=hmac_key,
        )
    )
    try:
        await _seed_hmac_test_admin(app_ok, "worm_admin", admin_pw)
        api_ok, mcp_ok, tools = await _call_audit_and_mcp_verify(
            app_ok, username="worm_admin", password=admin_pw
        )
        assert api_ok["valid"] is True and api_ok["checked_records"] >= 1
        assert mcp_ok["valid"] is True and mcp_ok["checked_records"] == api_ok["checked_records"]
        verify_tool = next(t for t in tools if t["name"] == "verify_worm_audit")
        assert "HMAC/SHA-256" in verify_tool["description"]
    finally:
        await app_ok.state.engine.dispose()

    # Mismatched key on same DB must fail both API and MCP verify
    app_wrong = create_app(
        Settings(
            HOSTGRID_ENV="testing",
            HOSTGRID_JWT_SECRET=jwt_secret,
            DATABASE_URL=db_url,
            HOSTGRID_AUDIT_HMAC_KEY="wrong-" + hmac_key,
        )
    )
    try:
        api_bad, mcp_bad, _ = await _call_audit_and_mcp_verify(
            app_wrong, username="worm_admin", password=admin_pw
        )
        assert api_bad["valid"] is False and api_bad["broken_at_seq_num"] == 1
        assert mcp_bad["valid"] is False and mcp_bad["broken_at_seq_num"] == 1
    finally:
        await app_wrong.state.engine.dispose()

    # Empty Settings key must NOT leak ambient os.environ["HOSTGRID_AUDIT_HMAC_KEY"]
    monkeypatch.setenv("HOSTGRID_AUDIT_HMAC_KEY", "ambient-env-should-not-leak")
    app_empty = create_app(
        Settings(
            HOSTGRID_ENV="testing",
            HOSTGRID_JWT_SECRET=jwt_secret,
            DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'worm_empty.db'}",
            HOSTGRID_AUDIT_HMAC_KEY="",
        )
    )
    try:
        await _seed_hmac_test_admin(app_empty, "worm_empty", admin_pw)
        api_emp, mcp_emp, _ = await _call_audit_and_mcp_verify(
            app_empty, username="worm_empty", password=admin_pw
        )
        assert api_emp["valid"] is True and mcp_emp["valid"] is True
        async with app_empty.state.session_factory() as session:
            ambient_mismatch = await verify_audit_chain(
                session, hmac_key="ambient-env-should-not-leak"
            )
            assert ambient_mismatch.valid is False
    finally:
        await app_empty.state.engine.dispose()


def _assert_acyclic_cve_module_imports() -> None:
    mod_names = (
        "app.services.cve.ecosystems",
        "app.services.cve.feed_parsers",
        "app.services.cve.matcher",
    )
    saved = {name: sys.modules.pop(name, None) for name in mod_names}
    try:
        fp_mod = importlib.import_module("app.services.cve.feed_parsers")
        matcher_mod = importlib.import_module("app.services.cve.matcher")
        assert fp_mod.resolve_ecosystem is matcher_mod.resolve_ecosystem
        assert matcher_mod.resolve_ecosystem("Red Hat", "9.4") == "RedHat:9"
    finally:
        for name, orig in saved.items():
            if orig is not None:
                sys.modules[name] = orig


def _recv_udp_packets(sock: socket.socket, count: int, out: list[bytes]) -> None:
    for _ in range(count):
        data, _ = sock.recvfrom(4096)
        out.append(data)


@pytest.mark.asyncio
async def test_req006_syslog_udp_condition_flush_and_acyclic_cve_imports() -> None:
    """REQ-006: Live UDP SyslogSiemSink Condition drain, asyncio.to_thread flush & acyclic CVEs."""
    _assert_acyclic_cve_module_imports()

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind(("127.0.0.1", 0))
    udp_sock.settimeout(3.0)
    port = int(udp_sock.getsockname()[1])
    received: list[bytes] = []
    receiver = threading.Thread(
        target=_recv_udp_packets,
        args=(udp_sock, 3, received),
        daemon=True,
    )
    receiver.start()
    try:
        sink = SyslogSiemSink(f"udp://127.0.0.1:{port}")
        for idx in range(3):
            assert sink.emit(severity=5, msgid=f"req006.ev{idx}", message=f"udp-msg-{idx}") is True
        assert sink.flush(timeout=3.0) is True
        receiver.join(timeout=3.0)
        decoded = [pkt.decode("utf-8") for pkt in received]
        assert len(decoded) == 3
        assert all(f"req006.ev{i}" in " ".join(decoded) for i in range(3))

        # Verify global sink draining through asyncio.to_thread(flush_syslog_sink)
        configure_syslog_sink(f"udp://127.0.0.1:{port}")
        global_pkts: list[bytes] = []
        global_rx = threading.Thread(
            target=_recv_udp_packets,
            args=(udp_sock, 1, global_pkts),
            daemon=True,
        )
        global_rx.start()
        assert emit_syslog_event(severity=5, msgid="req006.global", message="to-thread-flush")
        assert await asyncio.to_thread(flush_syslog_sink, 3.0) is True
        global_rx.join(timeout=3.0)
        assert len(global_pkts) == 1 and b"req006.global" in global_pkts[0]
    finally:
        configure_syslog_sink("")
        await asyncio.to_thread(flush_syslog_sink, 1.0)
        udp_sock.close()


@pytest.mark.asyncio
async def test_role_bootstrap_exec_driver_sql_and_env_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-002: exec_driver_sql preserves special-char passwords & _run_from_env."""
    executed_ddl: list[str] = []

    class _FakePgConn:
        async def execute(self, _stmt: Any, _params: dict[str, Any]) -> Any:
            return SimpleNamespace(first=lambda: None)

        async def exec_driver_sql(self, stmt: str) -> None:
            executed_ddl.append(stmt)

    class _FakePgEngine:
        dialect = SimpleNamespace(name="postgresql")

        @asynccontextmanager
        async def begin(self) -> AsyncIterator[_FakePgConn]:
            yield _FakePgConn()

    special_pw = f"p'w:param-{secrets.token_hex(8)}"
    provisioned = await provision_runtime_pg_role(
        cast(Any, _FakePgEngine()),
        role_name="hostgrid_app",
        password=special_pw,
    )
    assert provisioned is True
    expected_sql_pw = special_pw.replace("'", "''")
    assert any(f"PASSWORD '{expected_sql_pw}'" in sql for sql in executed_ddl)
    assert any(
        "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE alembic_version FROM hostgrid_app" in sql
        for sql in executed_ddl
    )

    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("HOSTGRID_APP_DB_PASSWORD", raising=False)
    assert await _run_from_env() == 2

    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path / 'bootstrap.db'}")
    monkeypatch.setenv("HOSTGRID_APP_DB_USER", "hostgrid_app")
    monkeypatch.setenv("HOSTGRID_APP_DB_PASSWORD", f" {secrets.token_hex(12)} ")
    assert await _run_from_env() == 0
