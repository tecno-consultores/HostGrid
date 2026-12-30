"""Real PostgreSQL 17 integration tests (Alembic, WORM advisory locks, full API & patching)."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import secrets
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from alembic.config import Config
from sqlalchemy import func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from alembic import command
from app.core.config import Settings
from app.core.security import create_access_token, hash_password, sha256_hex, utc_now
from app.core.totp import compute_totp_code, generate_totp_secret
from app.core.vault import VaultCryptoEnvelope
from app.db.base import create_engine_and_sessionmaker
from app.db.models import (
    AlertDelivery,
    AlertWebhook,
    BackgroundJob,
    IdempotencyRecord,
    Snapshot,
    User,
    WebhookOutbox,
)
from app.db.role_bootstrap import provision_runtime_pg_role
from app.db.schema import init_schema
from app.main import create_app
from app.services.alerts_service import (
    ALERT_WEBHOOK_VAULT_PURPOSE,
    process_due_webhook_outbox,
)
from app.services.eol.detector import seed_eol_catalog
from app.services.jobs_service import JOB_TYPE_RETENTION_PRUNE, _claim_next_job
from app.services.mfa_service import MFA_VAULT_PURPOSE
from app.services.rate_limit_store import PostgresRateLimiter, prune_stale_rate_limit_hits
from app.services.worm import append_audit_log, verify_audit_chain
from tests.conftest import FIXTURES_DIR, login_as

pytestmark = pytest.mark.postgres

SERVER_ROOT = Path(__file__).resolve().parents[1]
EXPECTED_TABLES = {
    "users",
    "enrollment_tokens",
    "hosts",
    "snapshots",
    "snapshot_packages",
    "findings",
    "snapshot_drift_items",
    "cve_advisories",
    "host_cve_matches",
    "eol_catalog",
    "tool_bundles",
    "audit_logs",
    "patch_plans",
    "patch_approvals",
    "idempotency_records",
    "revoked_tokens",
    "mfa_challenges",
    "alert_webhooks",
    "alert_deliveries",
    "background_jobs",
    "webhook_outbox",
    "rate_limit_hits",
}
REVISION_0007_TABLES = EXPECTED_TABLES - {"rate_limit_hits"}
REVISION_0005_TABLES = REVISION_0007_TABLES - {"background_jobs", "webhook_outbox"}
BASE_TABLES = REVISION_0005_TABLES - {
    "revoked_tokens",
    "mfa_challenges",
    "alert_webhooks",
    "alert_deliveries",
}
REVISION_0002_TABLES = REVISION_0005_TABLES - {
    "mfa_challenges",
    "alert_webhooks",
    "alert_deliveries",
}
REVISION_0004_TABLES = REVISION_0005_TABLES - {"alert_webhooks", "alert_deliveries"}


def _require_pg_url() -> str:
    pg_url = os.environ.get("HOSTGRID_PG_TEST_URL", "").strip()
    if not pg_url:
        pytest.skip("HOSTGRID_PG_TEST_URL not set; skipping real PostgreSQL integration test")
    return pg_url


def _alembic_config() -> Config:
    cfg = Config(str(SERVER_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(SERVER_ROOT / "alembic"))
    return cfg


async def _fetch_public_tables(pg_url: str) -> set[str]:
    engine, _ = create_engine_and_sessionmaker(pg_url)
    try:
        async with engine.connect() as conn:
            result = await conn.execute(
                text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
            )
            return {str(row[0]) for row in result.fetchall()}
    finally:
        await engine.dispose()


async def _fetch_user_columns(pg_url: str) -> set[str]:
    engine, _ = create_engine_and_sessionmaker(pg_url)
    try:
        async with engine.connect() as conn:
            result = await conn.execute(
                text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = 'public' AND table_name = 'users'"
                )
            )
            return {str(row[0]) for row in result.fetchall()}
    finally:
        await engine.dispose()


async def _truncate_all_tables(engine: AsyncEngine) -> None:
    table_list = ", ".join(sorted(EXPECTED_TABLES))
    async with engine.begin() as conn:
        await conn.execute(text(f"TRUNCATE TABLE {table_list} RESTART IDENTITY CASCADE"))


def test_postgres_alembic_upgrade_downgrade_cycle(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify incremental Alembic 0001 -> 0005 -> base -> head on PG 17."""
    pg_url = _require_pg_url()
    monkeypatch.setenv("DATABASE_URL", pg_url)
    cfg = _alembic_config()

    command.downgrade(cfg, "base")
    command.upgrade(cfg, "0001_initial_schema")
    tables_0001 = asyncio.run(_fetch_public_tables(pg_url))
    assert BASE_TABLES.issubset(tables_0001)
    assert "revoked_tokens" not in tables_0001
    assert "mfa_challenges" not in tables_0001

    command.upgrade(cfg, "0002_session_revocation")
    tables_0002 = asyncio.run(_fetch_public_tables(pg_url))
    assert REVISION_0002_TABLES.issubset(tables_0002)
    assert "mfa_challenges" not in tables_0002

    command.upgrade(cfg, "0003_mfa_totp_vault")
    tables_0003 = asyncio.run(_fetch_public_tables(pg_url))
    assert REVISION_0004_TABLES.issubset(tables_0003)
    assert "password_history_json" not in asyncio.run(_fetch_user_columns(pg_url))

    command.upgrade(cfg, "0004_password_history")
    assert "password_history_json" in asyncio.run(_fetch_user_columns(pg_url))
    assert "alert_webhooks" not in asyncio.run(_fetch_public_tables(pg_url))

    command.upgrade(cfg, "0005_alert_webhooks")
    tables_0005 = asyncio.run(_fetch_public_tables(pg_url))
    assert REVISION_0005_TABLES.issubset(tables_0005)
    assert "background_jobs" not in tables_0005

    command.upgrade(cfg, "0007_v030_outbox_and_jobs")
    tables_0007 = asyncio.run(_fetch_public_tables(pg_url))
    assert REVISION_0007_TABLES.issubset(tables_0007)
    assert "rate_limit_hits" not in tables_0007

    command.upgrade(cfg, "head")
    tables_head = asyncio.run(_fetch_public_tables(pg_url))
    assert EXPECTED_TABLES.issubset(tables_head)

    command.downgrade(cfg, "0007_v030_outbox_and_jobs")
    tables_back_7 = asyncio.run(_fetch_public_tables(pg_url))
    assert REVISION_0007_TABLES.issubset(tables_back_7)
    assert "rate_limit_hits" not in tables_back_7

    command.downgrade(cfg, "0006_v020_stig_worm_lifecycle")
    tables_0006 = asyncio.run(_fetch_public_tables(pg_url))
    assert REVISION_0005_TABLES.issubset(tables_0006)
    assert "background_jobs" not in tables_0006

    command.downgrade(cfg, "0005_alert_webhooks")
    assert REVISION_0005_TABLES.issubset(asyncio.run(_fetch_public_tables(pg_url)))

    command.downgrade(cfg, "0004_password_history")
    assert "alert_webhooks" not in asyncio.run(_fetch_public_tables(pg_url))

    command.downgrade(cfg, "0003_mfa_totp_vault")
    assert "password_history_json" not in asyncio.run(_fetch_user_columns(pg_url))

    command.downgrade(cfg, "0002_session_revocation")
    tables_back_2 = asyncio.run(_fetch_public_tables(pg_url))
    assert "mfa_challenges" not in tables_back_2

    command.downgrade(cfg, "0001_initial_schema")
    tables_back = asyncio.run(_fetch_public_tables(pg_url))
    assert "revoked_tokens" not in tables_back

    command.downgrade(cfg, "base")
    tables_after_down = asyncio.run(_fetch_public_tables(pg_url))
    assert EXPECTED_TABLES.isdisjoint(tables_after_down)

    command.upgrade(cfg, "head")
    tables_final = asyncio.run(_fetch_public_tables(pg_url))
    assert EXPECTED_TABLES.issubset(tables_final)


async def _append_concurrent_worm_entry(
    session_factory: async_sessionmaker[AsyncSession],
    idx: int,
) -> None:
    async with session_factory() as session:
        await append_audit_log(
            session,
            actor_id=None,
            actor_username=f"pg_worker_{idx}",
            action="pg.concurrent_worm_test",
            resource_type="test",
            resource_id=f"item-{idx}",
            details={"worker": idx},
        )
        await session.commit()


async def _assert_worm_trigger_blocks_mutations(pg_url: str) -> None:
    engine, session_factory = create_engine_and_sessionmaker(pg_url)
    try:
        await _truncate_all_tables(engine)
        async with session_factory() as session:
            entry = await append_audit_log(
                session,
                actor_id=None,
                actor_username="pg_worm_tester",
                action="pg.worm_trigger_check",
                resource_type="audit",
                resource_id="row-1",
                details={"ok": True},
            )
            await session.commit()
            seq = entry.seq_num

        with pytest.raises(DBAPIError, match="append-only WORM"):
            async with engine.begin() as conn:
                await conn.execute(
                    text("UPDATE audit_logs SET action = 'tampered' WHERE seq_num = :seq"),
                    {"seq": seq},
                )

        with pytest.raises(DBAPIError, match="append-only WORM"):
            async with engine.begin() as conn:
                await conn.execute(
                    text("DELETE FROM audit_logs WHERE seq_num = :seq"),
                    {"seq": seq},
                )

        async with session_factory() as session:
            verification = await verify_audit_chain(session)
        assert verification.valid is True
        assert verification.checked_records == 1
    finally:
        await engine.dispose()


def test_postgres_worm_trigger_blocks_update_and_delete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify PG17 trigger trg_audit_logs_worm_immutable aborts UPDATE and DELETE on audit_logs."""
    pg_url = _require_pg_url()
    monkeypatch.setenv("DATABASE_URL", pg_url)
    cfg = _alembic_config()
    command.upgrade(cfg, "head")
    asyncio.run(_assert_worm_trigger_blocks_mutations(pg_url))


async def test_postgres_worm_concurrent_advisory_lock() -> None:
    """Verify pg_advisory_xact_lock serializes concurrent WORM audit writes cleanly."""
    pg_url = _require_pg_url()
    engine, session_factory = create_engine_and_sessionmaker(pg_url)
    try:
        await init_schema(engine)
        await _truncate_all_tables(engine)
        await asyncio.gather(
            *[_append_concurrent_worm_entry(session_factory, idx) for idx in range(12)]
        )
        async with session_factory() as session:
            verification = await verify_audit_chain(session)
        assert verification.valid is True
        assert verification.checked_records == 12
        assert verification.first_seq_num == 1
        assert verification.last_seq_num == 12
        assert verification.broken_at_seq_num is None
    finally:
        await engine.dispose()


async def _seed_pg_users(
    session_factory: async_sessionmaker[AsyncSession],
    passwords: dict[str, str],
) -> None:
    async with session_factory() as session:
        await seed_eol_catalog(session)
        session.add_all(
            [
                User(
                    username="pg_admin",
                    email="pg-admin@hostgrid.local",
                    password_hash=hash_password(passwords["pg_admin"]),
                    role="admin",
                    is_active=True,
                ),
                User(
                    username="pg_operator",
                    email="pg-operator@hostgrid.local",
                    password_hash=hash_password(passwords["pg_operator"]),
                    role="operator",
                    is_active=True,
                ),
                User(
                    username="pg_approver",
                    email="pg-approver@hostgrid.local",
                    password_hash=hash_password(passwords["pg_approver"]),
                    role="approver",
                    is_active=True,
                ),
            ]
        )
        await session.commit()


def _build_pg_snapshot_payload(host_id: str) -> dict[str, object]:
    lynis_dat = (FIXTURES_DIR / "lynis_debian8.dat").read_text(encoding="utf-8")
    return {
        "host_id": host_id,
        "collected_at": datetime.now(UTC).isoformat(),
        "agent_version": "0.1.0",
        "connectivity_mode": "lan",
        "probe": {
            "os_family": "debian",
            "os_name": "Debian GNU/Linux",
            "os_version": "12",
            "kernel_version": "6.1.0-26-amd64",
            "arch": "amd64",
            "init_system": "systemd",
            "capabilities": {
                "network_inspector": {
                    "status": "supported",
                    "binary": "ss",
                    "fallback_used": False,
                }
            },
        },
        "packages": [
            {
                "package_manager": "dpkg",
                "name": "openssh-server",
                "source_package": "openssh",
                "epoch": "1",
                "version": "9.2p1-2+deb12u1",
                "release": "",
                "arch": "amd64",
            }
        ],
        "network": {
            "listening_sockets": [
                {
                    "proto": "tcp",
                    "local_addr": "127.0.0.1",
                    "port": 22,
                    "process": "sshd",
                    "pid": 120,
                }
            ]
        },
        "services": [{"name": "ssh.service", "state": "running", "init_system": "systemd"}],
        "sysctl": {"net.ipv4.ip_forward": "0"},
        "repos": {
            "access_ok": True,
            "gpg_verified": True,
            "configured_sources": ["deb https://mirror.internal/debian bookworm main"],
            "check_detail": "ok",
        },
        "lynis": {"executed": True, "lynis_version": "3.1.4", "report_dat": lynis_dat},
    }


def _build_osv_feed_payload() -> str:
    return json.dumps(
        {
            "vulns": [
                {
                    "id": "DSA-5724-1",
                    "aliases": ["CVE-2024-6387"],
                    "summary": "OpenSSH regreSSHion",
                    "database_specific": {"severity": "CRITICAL"},
                    "affected": [
                        {
                            "package": {"ecosystem": "Debian:12", "name": "openssh-server"},
                            "ranges": [
                                {"events": [{"introduced": "0"}, {"fixed": "1:9.2p1-2+deb12u3"}]}
                            ],
                        }
                    ],
                }
            ]
        }
    )


async def _enroll_host_and_ingest(
    client: httpx.AsyncClient,
    admin_hdr: dict[str, str],
) -> str:
    tok_resp = await client.post(
        "/api/v1/enrollments/tokens",
        headers=admin_hdr,
        json={"label": "pg-e2e", "environment": "prod", "ttl_minutes": 30},
    )
    assert tok_resp.status_code == 201
    reg_resp = await client.post(
        "/api/v1/enrollments/register",
        json={
            "enrollment_token": tok_resp.json()["enrollment_token"],
            "hostname": "pg-srv-01.internal",
            "machine_id_hash": sha256_hex("pg-srv-01-machine"),
            "os_family": "debian",
            "os_name": "Debian GNU/Linux",
            "os_version": "12",
            "kernel_version": "6.1.0-26-amd64",
            "arch": "amd64",
            "init_system": "systemd",
            "connectivity_mode": "lan",
        },
    )
    assert reg_resp.status_code == 201
    host_id = str(reg_resp.json()["host_id"])
    agent_cred = str(reg_resp.json()["agent_credential"])

    snap_resp = await client.post(
        "/api/v1/snapshots",
        headers={"Authorization": f"Bearer {agent_cred}"},
        json=_build_pg_snapshot_payload(host_id),
    )
    assert snap_resp.status_code == 201
    return host_id


async def _verify_cve_and_patching_flow(
    client: httpx.AsyncClient,
    *,
    admin_hdr: dict[str, str],
    op_hdr: dict[str, str],
    approver_hdr: dict[str, str],
    host_id: str,
) -> None:
    cve_resp = await client.post(
        "/api/v1/cves/import-feed",
        headers=admin_hdr,
        json={
            "feed_format": "osv",
            "ecosystem": "Debian:12",
            "payload": _build_osv_feed_payload(),
            "rescan_fleet": True,
        },
    )
    assert cve_resp.status_code == 200
    search_resp = await client.get("/api/v1/cves/search?q=CVE-2024-6387", headers=admin_hdr)
    assert search_resp.status_code == 200
    assert search_resp.json()["total"] == 1

    idem_key = str(uuid4())
    plan_payload = {
        "title": "PG Integration Patch Plan",
        "target_host_ids": [host_id],
        "packages": ["openssh-server"],
        "canary_percent": 50,
        "max_wave_percent": 100,
    }
    plan_1 = await client.post(
        "/api/v1/patching/plans",
        headers={**op_hdr, "Idempotency-Key": idem_key},
        json=plan_payload,
    )
    assert plan_1.status_code == 201
    plan_id = str(plan_1.json()["id"])

    plan_replay = await client.post(
        "/api/v1/patching/plans",
        headers={**op_hdr, "Idempotency-Key": idem_key},
        json=plan_payload,
    )
    assert plan_replay.status_code == 201
    assert plan_replay.json()["id"] == plan_id

    plan_conflict = await client.post(
        "/api/v1/patching/plans",
        headers={**op_hdr, "Idempotency-Key": idem_key},
        json={**plan_payload, "title": "Tampered Title"},
    )
    assert plan_conflict.status_code == 409

    dry_run = await client.post(
        f"/api/v1/patching/plans/{plan_id}/dry-run",
        headers=op_hdr,
        json={
            "outcomes": [
                {
                    "host_id": host_id,
                    "succeeded": True,
                    "repo_verified": True,
                    "planned_changes_count": 1,
                }
            ]
        },
    )
    assert dry_run.status_code == 200
    assert dry_run.json()["status"] == "PENDING_APPROVAL"

    self_approve = await client.post(
        f"/api/v1/patching/plans/{plan_id}/decision",
        headers=op_hdr,
        json={"decision": "approved", "rationale": "Self approval should fail"},
    )
    assert self_approve.status_code == 403

    approved = await client.post(
        f"/api/v1/patching/plans/{plan_id}/decision",
        headers=approver_hdr,
        json={"decision": "approved", "rationale": "Verified in PG integration test"},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "APPROVED"

    worm_resp = await client.get("/api/v1/audit/verify", headers=admin_hdr)
    assert worm_resp.status_code == 200
    worm_data = worm_resp.json()
    assert worm_data["valid"] is True
    assert worm_data["checked_records"] >= 6


async def _verify_pg_eol_and_mcp_flow(
    client: httpx.AsyncClient,
    *,
    admin_hdr: dict[str, str],
    op_hdr: dict[str, str],
    approver_hdr: dict[str, str],
    host_id: str,
) -> None:
    eol_list = await client.get("/api/v1/eol?os_family=debian", headers=op_hdr)
    assert eol_list.status_code == 200
    assert eol_list.json()["total"] >= 1

    eol_import = await client.post(
        "/api/v1/eol/import",
        headers=admin_hdr,
        json={
            "entries": [
                {
                    "os_family": "debian",
                    "os_version": "12",
                    "codename": "bookworm",
                    "standard_eol_date": "2028-06-10",
                    "notes": "PG17 EOL sync check",
                }
            ],
            "reevaluate_fleet": True,
        },
    )
    assert eol_import.status_code == 200
    assert eol_import.json()["hosts_reevaluated"] == 1

    mcp_list = await client.post(
        "/api/v1/mcp",
        headers=op_hdr,
        json={"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}},
    )
    assert mcp_list.status_code == 200
    assert len(mcp_list.json()["result"]["tools"]) == 10

    mcp_hosts = await client.post(
        "/api/v1/mcp",
        headers=op_hdr,
        json={
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "list_hosts", "arguments": {"limit": 10}},
        },
    )
    assert mcp_hosts.status_code == 200
    assert mcp_hosts.json()["result"]["structuredContent"]["total"] == 1

    mcp_plan = await client.post(
        "/api/v1/mcp",
        headers=op_hdr,
        json={
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "propose_patch_plan",
                "arguments": {
                    "title": "PG17 MCP Patch Proposal",
                    "target_host_ids": [host_id],
                    "packages": ["openssh-server"],
                    "canary_percent": 50,
                    "max_wave_percent": 100,
                },
            },
        },
    )
    assert mcp_plan.status_code == 200
    assert mcp_plan.json()["result"]["structuredContent"]["status"] == "DRY_RUN_READY"

    mcp_forbidden = await client.post(
        "/api/v1/mcp",
        headers=approver_hdr,
        json={
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "propose_patch_plan",
                "arguments": {
                    "title": "Unauthorized Approver Proposal",
                    "target_host_ids": [host_id],
                    "packages": ["openssh-server"],
                    "canary_percent": 50,
                    "max_wave_percent": 100,
                },
            },
        },
    )
    assert mcp_forbidden.status_code == 200
    assert mcp_forbidden.json()["error"]["code"] == -32003


async def _verify_pg_session_and_agent_lifecycle(
    client: httpx.AsyncClient,
    *,
    op_hdr: dict[str, str],
    host_id: str,
) -> None:
    revoke = await client.post(
        f"/api/v1/hosts/{host_id}/revoke-credential",
        headers=op_hdr,
        json={"rationale": "PG17 credential revocation check"},
    )
    assert revoke.status_code == 200
    detail = await client.get(f"/api/v1/hosts/{host_id}", headers=op_hdr)
    assert detail.json()["has_active_credential"] is False

    logout = await client.post("/api/v1/auth/logout", headers=op_hdr)
    assert logout.status_code == 200
    stale_op = await client.get("/api/v1/auth/me", headers=op_hdr)
    assert stale_op.status_code == 401


async def _verify_pg_mfa_and_vault(
    client: httpx.AsyncClient,
    *,
    admin_hdr: dict[str, str],
    approver_hdr: dict[str, str],
    approver_password: str,
) -> None:
    from app.core.totp import compute_totp_code

    enroll = await client.post("/api/v1/auth/mfa/enroll", headers=approver_hdr)
    assert enroll.status_code == 200
    secret_b32 = enroll.json()["secret_b32"]

    confirm = await client.post(
        "/api/v1/auth/mfa/confirm",
        headers=approver_hdr,
        json={"code": compute_totp_code(secret_b32)},
    )
    assert confirm.status_code == 200
    recovery_codes: list[str] = confirm.json()["recovery_codes"]
    assert len(recovery_codes) == 8

    step1 = await client.post(
        "/api/v1/auth/login",
        json={"username": "pg_approver", "password": approver_password},  # qa-secret-fixture-ok
    )
    assert step1.status_code == 200
    assert step1.json()["mfa_required"] is True

    step2 = await client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": step1.json()["challenge_token"], "code": recovery_codes[0]},
    )
    assert step2.status_code == 200

    v_status = await client.get("/api/v1/vault/status", headers=admin_hdr)
    assert v_status.status_code == 200
    assert v_status.json()["protected_secrets_count"] >= 1

    v_rotate = await client.post("/api/v1/vault/rotate-secrets", headers=admin_hdr)
    assert v_rotate.status_code == 200
    assert v_rotate.json()["already_current_count"] >= 1


async def _verify_pg_v020_crud_and_cascades(
    client: httpx.AsyncClient,
    *,
    admin_hdr: dict[str, str],
    op_hdr: dict[str, str],
    host_id: str,
) -> None:
    """Verify Task 8 CRUD, SQL Fleet KPIs, PatchPlan cancel, and PG17 FK cascades."""
    hosts_resp = await client.get("/api/v1/hosts?limit=1&offset=0", headers=admin_hdr)
    assert hosts_resp.status_code == 200
    assert hosts_resp.json()["summary"]["total_hosts"] == 1

    patched_host = await client.patch(
        f"/api/v1/hosts/{host_id}",
        headers=admin_hdr,
        json={"environment": "dmz"},
    )
    assert patched_host.status_code == 200
    assert patched_host.json()["environment"] == "dmz"

    # Enrollment tokens list + revoke
    extra_tok = await client.post(
        "/api/v1/enrollments/tokens",
        headers=admin_hdr,
        json={"label": "pg-temp-tok", "environment": "staging", "ttl_minutes": 15},
    )
    assert extra_tok.status_code == 201
    tok_list = await client.get("/api/v1/enrollments/tokens", headers=admin_hdr)
    assert tok_list.status_code == 200
    assert tok_list.json()["total"] >= 2
    assert (
        await client.delete(
            f"/api/v1/enrollments/tokens/{extra_tok.json()['id']}", headers=admin_hdr
        )
    ).status_code == 204

    # Tool bundles register + list + PATCH deactivate
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name="lynis")
        info.size = 4
        tf.addfile(info, io.BytesIO(b"test"))
    reg_b = await client.post(
        "/api/v1/bundles/register",
        headers=admin_hdr,
        data={"tool_name": "lynis", "version": "3.1.9", "arch": "noarch"},
        files={"file": ("lynis-3.1.9.tar.gz", buf.getvalue(), "application/gzip")},
    )
    assert reg_b.status_code == 201
    list_b = await client.get("/api/v1/bundles", headers=admin_hdr)
    assert list_b.status_code == 200
    assert list_b.json()["total"] == 1
    b_id = list_b.json()["items"][0]["id"]
    deact = await client.patch(
        f"/api/v1/bundles/{b_id}", headers=admin_hdr, json={"is_active": False}
    )
    assert deact.status_code == 200
    assert deact.json()["is_active"] is False

    # Cancel a pending PatchPlan cleanly
    cancel_p = await client.post(
        "/api/v1/patching/plans",
        headers={**op_hdr, "Idempotency-Key": str(uuid4())},
        json={"title": "PG Cancel Test", "target_host_ids": [host_id], "packages": ["openssl"]},
    )
    assert cancel_p.status_code == 201
    cancelled = await client.post(
        f"/api/v1/patching/plans/{cancel_p.json()['id']}/cancel",
        headers=op_hdr,
        json={"rationale": "PG17 cancel check"},
    )
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "CANCELLED"

    # Delete host verifying real PostgreSQL 17 FK ON DELETE CASCADE & SET NULL
    del_host = await client.delete(f"/api/v1/hosts/{host_id}", headers=admin_hdr)
    assert del_host.status_code == 204
    assert (await client.get(f"/api/v1/hosts/{host_id}", headers=admin_hdr)).status_code == 404


async def _run_pg_full_api_flow(
    pg_url: str,
    tmp_path: Path,
    ed25519_keys: tuple[str, str],
) -> None:
    priv_b64, pub_b64 = ed25519_keys
    bundles_dir = tmp_path / "bundles"
    bundles_dir.mkdir(parents=True, exist_ok=True)
    cve_cache_dir = tmp_path / "cve-cache"
    cve_cache_dir.mkdir(parents=True, exist_ok=True)
    settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=pg_url,
        HOSTGRID_BUNDLES_DIR=str(bundles_dir),
        HOSTGRID_CVE_CACHE_DIR=str(cve_cache_dir),
        HOSTGRID_BUNDLE_SIGNING_PRIVKEY_B64=priv_b64,
        HOSTGRID_BUNDLE_SIGNING_PUBKEY_B64=pub_b64,
    )
    app = create_app(settings)
    passwords = {
        "pg_admin": f"fake-PgAdmin-{secrets.token_hex(8)}",
        "pg_operator": f"fake-PgOper-{secrets.token_hex(8)}",
        "pg_approver": f"fake-PgAppr-{secrets.token_hex(8)}",
    }
    try:
        await _truncate_all_tables(app.state.engine)
        await _seed_pg_users(app.state.session_factory, passwords)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://pgtest") as client:
            admin_tok = await login_as(client, "pg_admin", passwords["pg_admin"])
            op_tok = await login_as(client, "pg_operator", passwords["pg_operator"])
            appr_tok = await login_as(client, "pg_approver", passwords["pg_approver"])
            admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
            op_hdr = {"Authorization": f"Bearer {op_tok}"}
            host_id = await _enroll_host_and_ingest(client, admin_hdr)
            await _verify_cve_and_patching_flow(
                client,
                admin_hdr=admin_hdr,
                op_hdr=op_hdr,
                approver_hdr={"Authorization": f"Bearer {appr_tok}"},
                host_id=host_id,
            )
            await _verify_pg_eol_and_mcp_flow(
                client,
                admin_hdr=admin_hdr,
                op_hdr=op_hdr,
                approver_hdr={"Authorization": f"Bearer {appr_tok}"},
                host_id=host_id,
            )
            await _verify_pg_v020_crud_and_cascades(
                client,
                admin_hdr=admin_hdr,
                op_hdr=op_hdr,
                host_id=host_id,
            )
            await _verify_pg_session_and_agent_lifecycle(
                client,
                op_hdr=op_hdr,
                host_id=await _enroll_host_and_ingest(client, admin_hdr),
            )
            await _verify_pg_mfa_and_vault(
                client,
                admin_hdr=admin_hdr,
                approver_hdr={"Authorization": f"Bearer {appr_tok}"},
                approver_password=passwords["pg_approver"],
            )
    finally:
        await app.state.engine.dispose()


def test_postgres_full_api_patching_and_idempotency(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    ed25519_keys: tuple[str, str],
) -> None:
    """Verify full API, CRUD cascades, MFA, Vault, and WORM on Alembic-migrated PG 17."""
    pg_url = _require_pg_url()
    monkeypatch.setenv("DATABASE_URL", pg_url)
    command.upgrade(_alembic_config(), "head")
    asyncio.run(_run_pg_full_api_flow(pg_url, tmp_path, ed25519_keys))


async def _verify_pg_unlogged_rate_limiter(pg_url: str) -> None:
    engine, session_factory = create_engine_and_sessionmaker(pg_url)
    try:
        await _truncate_all_tables(engine)
        async with engine.connect() as conn:
            relpersistence: object = (
                await conn.execute(
                    text(
                        "SELECT relpersistence::text FROM pg_class "
                        "WHERE relname = 'rate_limit_hits'"
                    )
                )
            ).scalar_one()
        assert str(relpersistence) == "u"

        limiter = PostgresRateLimiter(session_factory, max_requests=4, window_seconds=60)
        results = await asyncio.gather(
            *[limiter.check("10.20.30.40:/api/v1/auth/login") for _ in range(10)]
        )
        allowed_count = sum(1 for allowed, _ in results if allowed)
        blocked_count = sum(1 for allowed, retry in results if not allowed and retry >= 1)
        assert allowed_count == 4
        assert blocked_count == 6

        async with session_factory() as session:
            pruned = await prune_stale_rate_limit_hits(
                session,
                now=datetime.now(UTC).replace(year=2099),
                older_than_seconds=60,
            )
            await session.commit()
        assert pruned == 4
    finally:
        await engine.dispose()


def test_postgres_rate_limit_unlogged_and_concurrent(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify PG17 rate_limit_hits is UNLOGGED and atomic under concurrent advisory locks."""
    pg_url = _require_pg_url()
    monkeypatch.setenv("DATABASE_URL", pg_url)
    command.upgrade(_alembic_config(), "head")
    asyncio.run(_verify_pg_unlogged_rate_limiter(pg_url))


async def _seed_pg_outbox_rows(
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
    count: int,
) -> None:
    vault = VaultCryptoEnvelope.from_settings(settings)
    now = utc_now()
    async with session_factory() as session:
        admin = User(
            username="pg_outbox_admin",
            email="outbox@hostgrid.local",
            password_hash=hash_password(f"PgOutbox-{secrets.token_hex(6)}!1"),
            role="admin",
            is_active=True,
        )
        session.add(admin)
        await session.flush()
        wh_id = uuid4()
        wh = AlertWebhook(
            id=wh_id,
            name="PG17 Concurrent Hook",
            target_url="https://alerts.example.com/pg-outbox",
            secret_encrypted=vault.encrypt(
                b"pg17-outbox-webhook-secret-123456",
                scope=str(wh_id),
                purpose=ALERT_WEBHOOK_VAULT_PURPOSE,
            ),
            events_json=["cve.critical_exposed"],
            is_active=True,
            created_by=admin.id,
        )
        session.add(wh)
        await session.flush()
        session.add_all(
            [
                WebhookOutbox(
                    webhook_id=wh_id,
                    event_type="cve.critical_exposed",
                    payload_json={"seq": idx},
                    status="pending",
                    attempts=0,
                    max_attempts=5,
                    next_attempt_at=now - timedelta(seconds=5),
                )
                for idx in range(count)
            ]
        )
        await session.commit()


async def _verify_pg_concurrent_outbox(pg_url: str) -> None:
    settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=pg_url,
    )
    engine, session_factory = create_engine_and_sessionmaker(pg_url)
    try:
        await _truncate_all_tables(engine)
        await _seed_pg_outbox_rows(session_factory, settings, count=10)

        delivered_seqs: list[int] = []

        async def _slow_handler(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content.decode("utf-8"))
            delivered_seqs.append(int(body["data"]["seq"]))
            await asyncio.sleep(0.02)
            return httpx.Response(status_code=200)

        transport = httpx.MockTransport(_slow_handler)

        async def _worker() -> int:
            async with session_factory() as session:
                return await process_due_webhook_outbox(
                    session,
                    settings=settings,
                    limit=6,
                    transport=transport,
                )

        c1, c2 = await asyncio.gather(_worker(), _worker())
        assert c1 + c2 == 10
        assert len(delivered_seqs) == 10
        assert set(delivered_seqs) == set(range(10))

        async with session_factory() as session:
            delivery_total = int(
                (await session.execute(select(func.count(AlertDelivery.id)))).scalar_one()
            )
            statuses = list((await session.execute(select(WebhookOutbox.status))).scalars().all())
        assert delivery_total == 10
        assert statuses == ["delivered"] * 10
    finally:
        await engine.dispose()


def test_postgres_webhook_outbox_concurrent_workers_zero_duplicates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify PG17 SKIP LOCKED + in_progress lease delivers 10 outbox rows with 0 duplicates."""
    pg_url = _require_pg_url()
    monkeypatch.setenv("DATABASE_URL", pg_url)
    command.upgrade(_alembic_config(), "head")
    asyncio.run(_verify_pg_concurrent_outbox(pg_url))


async def _assert_role_ddl_denials(app_engine: AsyncEngine, seq: int) -> None:
    denied_queries: tuple[tuple[str, dict[str, int]], ...] = (
        ("UPDATE audit_logs SET action = 'tampered' WHERE seq_num = :seq", {"seq": seq}),
        ("DELETE FROM audit_logs WHERE seq_num = :seq", {"seq": seq}),
        ("TRUNCATE TABLE audit_logs", {}),
        ("INSERT INTO alembic_version (version_num) VALUES ('forged_rev')", {}),
    )
    for sql, params in denied_queries:
        with pytest.raises(DBAPIError):
            async with app_engine.begin() as conn:
                await conn.execute(text(sql), params)


async def _verify_pg_role_bootstrap_and_worm(pg_url: str) -> None:
    # REQ-002: Password containing single quote (') and bind-like token (:param)
    app_pw = f"hg'app:param_{secrets.token_hex(12)}"
    hmac_key = secrets.token_hex(24)
    admin_engine, _ = create_engine_and_sessionmaker(pg_url)
    try:
        await _truncate_all_tables(admin_engine)
        assert await provision_runtime_pg_role(
            admin_engine, role_name="hostgrid_app", password=app_pw
        )
        # Re-run to verify idempotent ALTER ROLE with special chars in password
        assert await provision_runtime_pg_role(
            admin_engine, role_name="hostgrid_app", password=app_pw
        )
    finally:
        await admin_engine.dispose()

    app_url = make_url(pg_url).set(username="hostgrid_app", password=app_pw)
    app_engine, app_factory = create_engine_and_sessionmaker(
        app_url.render_as_string(hide_password=False),
        audit_hmac_key=hmac_key,
    )
    try:
        async with app_factory() as session:
            entry = await append_audit_log(
                session,
                actor_id=None,
                actor_username="hostgrid_app_tester",
                action="req002.least_privilege_check",
                resource_type="audit",
                resource_id="pg-role-1",
                details={"role": "hostgrid_app"},
            )
            await session.commit()
            seq = entry.seq_num
            selected: str = (
                await session.execute(
                    text("SELECT action FROM audit_logs WHERE seq_num = :seq"),
                    {"seq": seq},
                )
            ).scalar_one()
            assert selected == "req002.least_privilege_check"

        await _assert_role_ddl_denials(app_engine, seq)

        async with app_factory() as session:
            ok = await verify_audit_chain(session, hmac_key=hmac_key)
            bad = await verify_audit_chain(session, hmac_key="wrong-" + hmac_key)
        assert ok.valid is True and ok.checked_records == 1
        assert bad.valid is False and bad.broken_at_seq_num == 1
    finally:
        await app_engine.dispose()


def test_postgres_role_bootstrap_least_privilege_and_worm_hmac(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-002: Provision hostgrid_app with ' and :param password; enforce WORM & HMAC on PG17."""
    pg_url = _require_pg_url()
    monkeypatch.setenv("DATABASE_URL", pg_url)
    command.upgrade(_alembic_config(), "head")
    asyncio.run(_verify_pg_role_bootstrap_and_worm(pg_url))


async def _fetch_public_indexes(pg_url: str) -> set[str]:
    engine, _ = create_engine_and_sessionmaker(pg_url)
    try:
        async with engine.connect() as conn:
            result = await conn.execute(
                text("SELECT indexname FROM pg_indexes WHERE schemaname = 'public'")
            )
            return {str(row[0]) for row in result.fetchall()}
    finally:
        await engine.dispose()


def test_postgres_migration_0009_indexes_and_downgrade(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """M-03: Verify Alembic 0009 creates operational indexes and drops redundant CVE index."""
    pg_url = _require_pg_url()
    monkeypatch.setenv("DATABASE_URL", pg_url)
    cfg = _alembic_config()
    new_indexes = {
        "ix_rate_limit_hits_hit_at",
        "ix_background_jobs_status_locked_at",
        "ix_webhook_outbox_status_updated_at",
    }

    command.upgrade(cfg, "head")
    idx_head = asyncio.run(_fetch_public_indexes(pg_url))
    assert new_indexes.issubset(idx_head)
    assert "ix_cve_ecosystem_pkg_id" not in idx_head

    command.downgrade(cfg, "0008_v030_pg_rate_limit")
    idx_0008 = asyncio.run(_fetch_public_indexes(pg_url))
    assert new_indexes.isdisjoint(idx_0008)
    assert "ix_cve_ecosystem_pkg_id" in idx_0008

    command.upgrade(cfg, "head")
    idx_final = asyncio.run(_fetch_public_indexes(pg_url))
    assert new_indexes.issubset(idx_final)
    assert "ix_cve_ecosystem_pkg_id" not in idx_final


async def _verify_pg_concurrent_background_jobs_and_stale_reclaim(pg_url: str) -> None:
    engine, session_factory = create_engine_and_sessionmaker(pg_url)
    now = utc_now()
    stale_at = now - timedelta(seconds=1000)
    try:
        await _truncate_all_tables(engine)
        async with session_factory() as session:
            pending_jobs = [
                BackgroundJob(
                    job_type=JOB_TYPE_RETENTION_PRUNE,
                    status="pending",
                    payload_json={"idx": i},
                    run_after=now - timedelta(seconds=10 - i),
                )
                for i in range(6)
            ]
            reclaimable = BackgroundJob(
                job_type=JOB_TYPE_RETENTION_PRUNE,
                status="running",
                payload_json={"stale": "reclaim"},
                attempts=1,
                max_attempts=3,
                run_after=stale_at,
                locked_by="crashed-worker-a",
                locked_at=stale_at,
            )
            exhausted = BackgroundJob(
                job_type=JOB_TYPE_RETENTION_PRUNE,
                status="running",
                payload_json={"stale": "exhausted"},
                attempts=3,
                max_attempts=3,
                run_after=stale_at - timedelta(seconds=1),
                locked_by="crashed-worker-b",
                locked_at=stale_at,
            )
            session.add_all([*pending_jobs, reclaimable, exhausted])
            await session.commit()
            rec_id, ex_id = reclaimable.id, exhausted.id

        async def _claim_one(idx: int) -> str | None:
            async with session_factory() as session:
                job = await _claim_next_job(session, worker_id=f"pg-worker-{idx}")
                return str(job.id) if job is not None else None

        claimed_raw = await asyncio.gather(*[_claim_one(i) for i in range(8)])
        claimed_ids = [cid for cid in claimed_raw if cid is not None]
        assert len(claimed_ids) == 7
        assert len(set(claimed_ids)) == 7
        assert str(rec_id) in claimed_ids

        async with session_factory() as session:
            rec_row = (
                await session.execute(select(BackgroundJob).where(BackgroundJob.id == rec_id))
            ).scalar_one()
            ex_row = (
                await session.execute(select(BackgroundJob).where(BackgroundJob.id == ex_id))
            ).scalar_one()
        assert rec_row.attempts == 2
        assert ex_row.status == "failed"
        assert ex_row.error_detail == "Worker lease expired"
        assert ex_row.finished_at is not None
    finally:
        await engine.dispose()


def test_postgres_background_jobs_concurrent_skip_locked_and_stale_reclaim(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-03: Verify PG17 SKIP LOCKED zero-duplicate job claim + stale running reclaim."""
    pg_url = _require_pg_url()
    monkeypatch.setenv("DATABASE_URL", pg_url)
    command.upgrade(_alembic_config(), "head")
    asyncio.run(_verify_pg_concurrent_background_jobs_and_stale_reclaim(pg_url))


async def _verify_pg_enrollment_and_snapshot_concurrency_races(pg_url: str) -> None:
    settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=pg_url,
    )
    app = create_app(settings)
    admin_pw = f"PgRace-{secrets.token_hex(8)}!1"
    try:
        await _truncate_all_tables(app.state.engine)
        async with app.state.session_factory() as session:
            await seed_eol_catalog(session)
            session.add(
                User(
                    username="pg_race_admin",
                    email="race@hostgrid.local",
                    password_hash=hash_password(admin_pw),
                    role="admin",
                    is_active=True,
                )
            )
            await session.commit()

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://pgtest") as client:
            tok = await login_as(client, "pg_race_admin", admin_pw)
            hdr = {"Authorization": f"Bearer {tok}"}

            enr_tok = await client.post(
                "/api/v1/enrollments/tokens",
                headers=hdr,
                json={"label": "pg-race-tok", "environment": "prod", "ttl_minutes": 15},
            )
            assert enr_tok.status_code == 201
            raw_tok = enr_tok.json()["enrollment_token"]

            def _reg_body(idx: int) -> dict[str, object]:
                return {
                    "enrollment_token": raw_tok,
                    "hostname": f"race-node-{idx}.internal",
                    "machine_id_hash": sha256_hex(f"pg-race-machine-{idx}"),
                    "os_family": "debian",
                    "os_name": "Debian GNU/Linux",
                    "os_version": "12",
                    "kernel_version": "6.1.0",
                    "arch": "amd64",
                    "init_system": "systemd",
                    "connectivity_mode": "lan",
                }

            r1, r2 = await asyncio.gather(
                client.post("/api/v1/enrollments/register", json=_reg_body(1)),
                client.post("/api/v1/enrollments/register", json=_reg_body(2)),
            )
            assert sorted([r1.status_code, r2.status_code]) == [201, 401]
            winner = r1 if r1.status_code == 201 else r2
            host_id = str(winner.json()["host_id"])
            agent_hdr = {"Authorization": f"Bearer {winner.json()['agent_credential']}"}

            idem_key = str(uuid4())
            snap_payload = _build_pg_snapshot_payload(host_id)
            snap_resps = await asyncio.gather(
                *[
                    client.post(
                        "/api/v1/snapshots",
                        headers={**agent_hdr, "Idempotency-Key": idem_key},
                        json=snap_payload,
                    )
                    for _ in range(4)
                ]
            )
            assert [r.status_code for r in snap_resps] == [201, 201, 201, 201]
            snap_ids = {r.json()["snapshot_id"] for r in snap_resps}
            assert len(snap_ids) == 1

        async with app.state.session_factory() as session:
            snap_count = int(
                (await session.execute(select(func.count(Snapshot.id)))).scalar_one()
            )
            idem_count = int(
                (await session.execute(select(func.count(IdempotencyRecord.id)))).scalar_one()
            )
        assert snap_count == 1 and idem_count == 1
    finally:
        await app.state.engine.dispose()


def test_postgres_enrollment_token_and_idempotent_snapshot_races(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify PG17 atomic single-use EnrollmentToken (1x201/1x401) and snapshot idempotency race."""
    pg_url = _require_pg_url()
    monkeypatch.setenv("DATABASE_URL", pg_url)
    command.upgrade(_alembic_config(), "head")
    asyncio.run(_verify_pg_enrollment_and_snapshot_concurrency_races(pg_url))


async def _verify_pg_crud_api_as_hostgrid_app(pg_url: str, tmp_path: Path) -> None:
    app_pw = f"hg_app_{secrets.token_hex(12)}!1"
    admin_pw = f"AppCrudAdmin-{secrets.token_hex(8)}!1"
    admin_engine, _ = create_engine_and_sessionmaker(pg_url)
    try:
        await _truncate_all_tables(admin_engine)
        assert await provision_runtime_pg_role(
            admin_engine, role_name="hostgrid_app", password=app_pw
        )
    finally:
        await admin_engine.dispose()

    app_url = make_url(pg_url).set(username="hostgrid_app", password=app_pw)
    settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        HOSTGRID_AUDIT_HMAC_KEY=secrets.token_hex(24),
        DATABASE_URL=app_url.render_as_string(hide_password=False),
        HOSTGRID_BUNDLES_DIR=str(tmp_path / "app_bundles"),
        HOSTGRID_CVE_CACHE_DIR=str(tmp_path / "app_cve"),
        HOSTGRID_BOOTSTRAP_ADMIN_USERNAME="lp_admin",
        HOSTGRID_BOOTSTRAP_ADMIN_EMAIL="lp-admin@hostgrid.local",
        HOSTGRID_BOOTSTRAP_ADMIN_PASSWORD=admin_pw,
    )
    app = create_app(settings)
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://pgapp") as client:
                tok = await login_as(client, "lp_admin", admin_pw)
                hdr = {"Authorization": f"Bearer {tok}"}
                host_id = await _enroll_host_and_ingest(client, hdr)

                listed = await client.get("/api/v1/hosts", headers=hdr)
                assert listed.status_code == 200 and listed.json()["total"] == 1

                patched = await client.patch(
                    f"/api/v1/hosts/{host_id}",
                    headers=hdr,
                    json={"environment": "staging"},
                )
                assert patched.status_code == 200 and patched.json()["environment"] == "staging"

                verified = await client.get("/api/v1/audit/verify", headers=hdr)
                assert verified.status_code == 200 and verified.json()["valid"] is True

                deleted = await client.delete(f"/api/v1/hosts/{host_id}", headers=hdr)
                assert deleted.status_code == 204
    finally:
        await app.state.engine.dispose()


def test_postgres_crud_api_as_least_privilege_hostgrid_app(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Verify full REST CRUD & WORM API execution connected strictly as hostgrid_app."""
    pg_url = _require_pg_url()
    monkeypatch.setenv("DATABASE_URL", pg_url)
    command.upgrade(_alembic_config(), "head")
    asyncio.run(_verify_pg_crud_api_as_hostgrid_app(pg_url, tmp_path))


async def _verify_pg_concurrent_login_and_worm_mutations(pg_url: str, tmp_path: Path) -> None:
    admin_pw = f"DeadlockAdmin-{secrets.token_hex(8)}!1"
    reset_engine, _ = create_engine_and_sessionmaker(pg_url)
    try:
        await _truncate_all_tables(reset_engine)
    finally:
        await reset_engine.dispose()

    settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        HOSTGRID_AUDIT_HMAC_KEY=secrets.token_hex(24),
        HOSTGRID_AUTH_RATE_LIMIT_PER_MIN=200,
        DATABASE_URL=pg_url,
        HOSTGRID_BUNDLES_DIR=str(tmp_path / "dl_bundles"),
        HOSTGRID_CVE_CACHE_DIR=str(tmp_path / "dl_cve"),
        HOSTGRID_BOOTSTRAP_ADMIN_USERNAME="dl_admin",
        HOSTGRID_BOOTSTRAP_ADMIN_EMAIL="dl-admin@hostgrid.local",
        HOSTGRID_BOOTSTRAP_ADMIN_PASSWORD=admin_pw,
    )
    app = create_app(settings)
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://pgdl") as client:
                tokens = [await login_as(client, "dl_admin", admin_pw) for _ in range(4)]

                async def _do_login() -> int:
                    r = await client.post(
                        "/api/v1/auth/login",
                        json={"username": "dl_admin", "password": admin_pw},
                    )
                    return r.status_code

                async def _do_refresh(tok: str) -> int:
                    r = await client.post(
                        "/api/v1/auth/refresh",
                        headers={"Authorization": f"Bearer {tok}"},
                    )
                    return r.status_code

                async def _do_enroll_token(tok: str, idx: int) -> int:
                    r = await client.post(
                        "/api/v1/enrollments/tokens",
                        headers={"Authorization": f"Bearer {tok}"},
                        json={"label": f"dl-tok-{idx}", "environment": "prod", "ttl_minutes": 15},
                    )
                    return r.status_code

                statuses = await asyncio.gather(
                    _do_login(),
                    _do_login(),
                    _do_login(),
                    _do_refresh(tokens[0]),
                    _do_refresh(tokens[1]),
                    _do_enroll_token(tokens[2], 1),
                    _do_enroll_token(tokens[3], 2),
                )
                assert all(code in (200, 201) for code in statuses), statuses

                verify_tok = await login_as(client, "dl_admin", admin_pw)
                worm = await client.get(
                    "/api/v1/audit/verify",
                    headers={"Authorization": f"Bearer {verify_tok}"},
                )
                assert worm.status_code == 200
                assert worm.json()["valid"] is True
    finally:
        await app.state.engine.dispose()


def test_postgres_concurrent_login_and_worm_mutations_zero_deadlocks(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Verify concurrent logins + refresh/token mutations for same user never AB-BA deadlock."""
    pg_url = _require_pg_url()
    monkeypatch.setenv("DATABASE_URL", pg_url)
    command.upgrade(_alembic_config(), "head")
    asyncio.run(_verify_pg_concurrent_login_and_worm_mutations(pg_url, tmp_path))


async def _seed_pg_vault_rotation_state(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    vault_k1: VaultCryptoEnvelope,
    admin_pw: str,
    target_pw: str,
) -> tuple[UUID, str]:
    admin_totp = generate_totp_secret()
    target_totp = generate_totp_secret()
    admin_id = uuid4()
    target_id = uuid4()
    webhook_id = uuid4()
    async with session_factory() as session:
        session.add_all(
            [
                User(
                    id=admin_id,
                    username="pg_vault_admin",
                    email="pg-vault-admin@hostgrid.local",
                    password_hash=hash_password(admin_pw),
                    role="admin",
                    is_active=True,
                    mfa_enabled=True,
                    mfa_secret_encrypted=vault_k1.encrypt(
                        admin_totp.encode("ascii"),
                        scope=str(admin_id),
                        purpose=MFA_VAULT_PURPOSE,
                    ),
                ),
                User(
                    id=target_id,
                    username="pg_vault_target",
                    email="pg-vault-target@hostgrid.local",
                    password_hash=hash_password(target_pw),
                    role="operator",
                    is_active=True,
                    mfa_enabled=True,
                    mfa_secret_encrypted=vault_k1.encrypt(
                        target_totp.encode("ascii"),
                        scope=str(target_id),
                        purpose=MFA_VAULT_PURPOSE,
                    ),
                ),
            ]
        )
        await session.flush()
        session.add(
            AlertWebhook(
                id=webhook_id,
                name="PG Vault Rotation Hook",
                target_url="https://alerts.example.com/pg-rot",
                secret_encrypted=vault_k1.encrypt(
                    f"placeholder-wh-{secrets.token_hex(12)}".encode("ascii"),
                    scope=str(webhook_id),
                    purpose=ALERT_WEBHOOK_VAULT_PURPOSE,
                ),
                events_json=["ops.test"],
                is_active=True,
                created_by=admin_id,
            )
        )
        await session.commit()
    return admin_id, admin_totp


async def _verify_pg_vault_rotation_concurrent_with_login(pg_url: str, tmp_path: Path) -> None:
    k1 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    k2 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    jwt_secret = secrets.token_hex(32)
    admin_pw = f"VaultRotAdmin-{secrets.token_hex(8)}!1"
    target_pw = f"VaultRotTarget-{secrets.token_hex(8)}!1"

    settings_k1 = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=jwt_secret,
        DATABASE_URL=pg_url,
        HOSTGRID_VAULT_ACTIVE_KID="k1",
        HOSTGRID_VAULT_KEYRING_JSON=json.dumps({"k1": k1}),
    )
    settings_k2 = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=jwt_secret,
        HOSTGRID_AUDIT_HMAC_KEY=secrets.token_hex(24),
        HOSTGRID_AUTH_RATE_LIMIT_PER_MIN=200,
        DATABASE_URL=pg_url,
        HOSTGRID_BUNDLES_DIR=str(tmp_path / "vr_bundles"),
        HOSTGRID_CVE_CACHE_DIR=str(tmp_path / "vr_cve"),
        HOSTGRID_VAULT_ACTIVE_KID="k2",
        HOSTGRID_VAULT_KEYRING_JSON=json.dumps({"k1": k1, "k2": k2}),
    )
    vault_k1 = VaultCryptoEnvelope.from_settings(settings_k1)
    vault_k2 = VaultCryptoEnvelope.from_settings(settings_k2)

    app = create_app(settings_k2)
    try:
        await _truncate_all_tables(app.state.engine)
        admin_id, admin_totp = await _seed_pg_vault_rotation_state(
            app.state.session_factory,
            vault_k1=vault_k1,
            admin_pw=admin_pw,
            target_pw=target_pw,
        )
        admin_tok, _ = create_access_token(
            user_id=admin_id,
            username="pg_vault_admin",
            role="admin",
            secret=jwt_secret,  # secret-scan-ignore
            expire_minutes=15,
            token_version=1,
        )
        step_up = compute_totp_code(admin_totp)

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://pgvr") as client:
            rot_resp, login1, login2 = await asyncio.gather(
                client.post(
                    "/api/v1/vault/rotate-secrets",
                    headers={
                        "Authorization": f"Bearer {admin_tok}",
                        "X-HostGrid-StepUp-Code": step_up,
                    },
                ),
                client.post(
                    "/api/v1/auth/login",
                    json={"username": "pg_vault_target", "password": target_pw},
                ),
                client.post(
                    "/api/v1/auth/login",
                    json={"username": "pg_vault_target", "password": target_pw},
                ),
            )
            assert rot_resp.status_code == 200, rot_resp.text
            assert rot_resp.json()["rotated_count"] == 3
            assert login1.status_code == 200, login1.text
            assert login2.status_code == 200, login2.text

            worm = await client.get(
                "/api/v1/audit/verify",
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert worm.status_code == 200 and worm.json()["valid"] is True

        async with app.state.session_factory() as session:
            target_row = (
                await session.execute(select(User).where(User.username == "pg_vault_target"))
            ).scalar_one()
        assert target_row.mfa_secret_encrypted is not None
        assert vault_k2.envelope_kid(target_row.mfa_secret_encrypted) == "k2"
    finally:
        await app.state.engine.dispose()


def test_postgres_vault_rotation_concurrent_with_login_zero_deadlocks(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Round 3 #1: Step-Up vault rotation concurrent with target user login never deadlocks."""
    pg_url = _require_pg_url()
    monkeypatch.setenv("DATABASE_URL", pg_url)
    command.upgrade(_alembic_config(), "head")
    asyncio.run(_verify_pg_vault_rotation_concurrent_with_login(pg_url, tmp_path))


async def _verify_pg_concurrent_refresh_and_logout(pg_url: str, tmp_path: Path) -> None:
    admin_pw = f"AuthRaceAdmin-{secrets.token_hex(8)}!1"
    reset_engine, _ = create_engine_and_sessionmaker(pg_url)
    try:
        await _truncate_all_tables(reset_engine)
    finally:
        await reset_engine.dispose()

    settings = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        HOSTGRID_AUDIT_HMAC_KEY=secrets.token_hex(24),
        HOSTGRID_AUTH_RATE_LIMIT_PER_MIN=200,
        DATABASE_URL=pg_url,
        HOSTGRID_BUNDLES_DIR=str(tmp_path / "ar_bundles"),
        HOSTGRID_CVE_CACHE_DIR=str(tmp_path / "ar_cve"),
        HOSTGRID_BOOTSTRAP_ADMIN_USERNAME="ar_admin",
        HOSTGRID_BOOTSTRAP_ADMIN_EMAIL="ar-admin@hostgrid.local",
        HOSTGRID_BOOTSTRAP_ADMIN_PASSWORD=admin_pw,
    )
    app = create_app(settings)
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://pgar") as client:
                for _ in range(3):
                    tok = await login_as(client, "ar_admin", admin_pw)
                    hdr = {"Authorization": f"Bearer {tok}"}
                    r1, r2 = await asyncio.gather(
                        client.post("/api/v1/auth/refresh", headers=hdr),
                        client.post("/api/v1/auth/refresh", headers=hdr),
                    )
                    assert {r1.status_code, r2.status_code} == {200, 401}, (
                        r1.status_code,
                        r2.status_code,
                    )

                for _ in range(3):
                    tok = await login_as(client, "ar_admin", admin_pw)
                    hdr = {"Authorization": f"Bearer {tok}"}
                    l1, l2 = await asyncio.gather(
                        client.post("/api/v1/auth/logout", headers=hdr),
                        client.post("/api/v1/auth/logout", headers=hdr),
                    )
                    codes = {l1.status_code, l2.status_code}
                    assert codes.issubset({200, 401}) and 200 in codes, codes

                verify_tok = await login_as(client, "ar_admin", admin_pw)
                worm = await client.get(
                    "/api/v1/audit/verify",
                    headers={"Authorization": f"Bearer {verify_tok}"},
                )
                assert worm.status_code == 200 and worm.json()["valid"] is True
    finally:
        await app.state.engine.dispose()


def test_postgres_concurrent_refresh_and_logout_zero_500s(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Round 3 #8: Concurrent refresh returns {200, 401} and concurrent logout returns zero 500s."""
    pg_url = _require_pg_url()
    monkeypatch.setenv("DATABASE_URL", pg_url)
    command.upgrade(_alembic_config(), "head")
    asyncio.run(_verify_pg_concurrent_refresh_and_logout(pg_url, tmp_path))
