# SPDX-License-Identifier: GPL-3.0-only
"""Ola 0 adversarial security tests (SEG-11..13, CONS-08..11, CONS-20/26/27) & Mode 1 MCP Gate."""

from __future__ import annotations

import base64
import io
import ipaddress
import re
import secrets
import tarfile
import time
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fastapi import Request
from pydantic import ValidationError
from sqlalchemy import update

from app.core.config import Settings
from app.core.errors import DomainError
from app.core.rate_limit import extract_client_ip, is_trusted_proxy_peer
from app.core.security import create_access_token
from app.core.syslog_sink import SyslogSiemSink
from app.db.base import create_engine_and_sessionmaker
from app.db.models import AuditLog, User
from app.db.role_bootstrap import (
    build_role_bootstrap_statements,
    provision_runtime_pg_role,
    validate_pg_role_name,
)
from app.db.schema import init_schema
from app.main import _is_https_request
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
