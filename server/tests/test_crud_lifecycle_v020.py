# SPDX-License-Identifier: GPL-3.0-only
"""Task 8 tests: CRUD lifecycle, SQL Fleet KPIs, PatchPlan cancel/FAILED_DRY_RUN, MCP & mutmut."""

from __future__ import annotations

import io
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from app.core.config import Settings
from app.core.security import sha256_hex
from app.db.models import AuditLog, ToolBundle
from mutmut_gates import _run_mutmut_suite, evaluate_mutmut_results
from tests.conftest import login_as


def _minimal_tar_gz(label: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name="lynis")
        info.size = len(label)
        tf.addfile(info, io.BytesIO(label))
    return buf.getvalue()


def test_mutmut_gate_fails_closed_on_zero_mutants() -> None:
    """REQ-007: mutmut_gates fails closed on 0 mutants, no_tests > 0, or not_checked > 0."""
    assert evaluate_mutmut_results(0, 0, 0, 0) == 0.0
    assert evaluate_mutmut_results(8, 2, 0, 0) == 80.0
    assert evaluate_mutmut_results(10, 0, 0, 0, no_tests=1) == 0.0
    assert evaluate_mutmut_results(10, 0, 0, 0, not_checked=1) == 0.0
    assert evaluate_mutmut_results(10, 0, 0, 0, no_tests=2, not_checked=3) == 0.0


def test_l02_mutmut_gate_unlinks_stale_stats_before_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L-02: _run_mutmut_suite removes stale mutants/mutmut-cicd-stats.json before mutmut run."""
    monkeypatch.chdir(tmp_path)
    mutants_dir = tmp_path / "mutants"
    mutants_dir.mkdir()
    stale = mutants_dir / "mutmut-cicd-stats.json"
    stale.write_text('{"killed": 99}', encoding="utf-8")
    seen_exists_at_run: list[bool] = []

    def _fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        if len(cmd) > 1 and cmd[1] == "run":
            seen_exists_at_run.append(stale.exists())
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr("mutmut_gates.subprocess.run", _fake_run)
    out = _run_mutmut_suite("mutmut")
    assert seen_exists_at_run == [False]
    assert out == Path("mutants/mutmut-cicd-stats.json")


async def test_fleet_kpi_summary_and_host_patch_delete_crud(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """Verify GET /hosts SQL FleetKpiSummary, PATCH /hosts/{id}, and cascade DELETE /hosts/{id}."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    op_tok = await login_as(api_client, "operator_u", "OperPass!123")
    view_tok = await login_as(api_client, "viewer_u", "ViewPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    op_hdr = {"Authorization": f"Bearer {op_tok}"}
    view_hdr = {"Authorization": f"Bearer {view_tok}"}

    # Enroll host 1 (Debian 8 EOL, hardening 60) and ingest agentless host 2 (Debian 12, score 80)
    tok_resp = await api_client.post(
        "/api/v1/enrollments/tokens",
        headers=op_hdr,
        json={"label": "kpi-host-1", "environment": "prod", "ttl_minutes": 30},
    )
    assert tok_resp.status_code == 201
    reg = await api_client.post(
        "/api/v1/enrollments/register",
        json={
            "enrollment_token": tok_resp.json()["enrollment_token"],
            "hostname": "srv-kpi-01.internal",
            "machine_id_hash": sha256_hex("srv-kpi-01"),
            "os_family": "debian",
            "os_name": "Debian GNU/Linux",
            "os_version": "8",
            "kernel_version": "3.16.0",
            "arch": "amd64",
            "init_system": "sysvinit",
            "connectivity_mode": "lan",
        },
    )
    assert reg.status_code == 201
    h1_id = reg.json()["host_id"]
    h1_hdr = {"Authorization": f"Bearer {reg.json()['agent_credential']}"}

    s1 = await api_client.post(
        "/api/v1/snapshots",
        headers=h1_hdr,
        json={
            "host_id": h1_id,
            "collected_at": datetime.now(UTC).isoformat(),
            "agent_version": "0.2.0",
            "connectivity_mode": "lan",
            "probe": {
                "os_family": "debian",
                "os_name": "Debian GNU/Linux",
                "os_version": "8",
                "kernel_version": "3.16.0",
                "arch": "amd64",
                "init_system": "sysvinit",
                "capabilities": {},
            },
            "repos": {"access_ok": True, "gpg_verified": True, "configured_sources": []},
            "lynis": {
                "executed": True,
                "lynis_version": "3.1.4",
                "report_dat": "lynis_version=3.1.4\nhardening_index=60\n",
            },
        },
    )
    assert s1.status_code == 201

    s2 = await api_client.post(
        "/api/v1/snapshots/import-agentless",
        headers=op_hdr,
        json={
            "hostname": "srv-kpi-02.internal",
            "machine_id_hash": sha256_hex("srv-kpi-02"),
            "environment": "dev",
            "collected_at": datetime.now(UTC).isoformat(),
            "connectivity_mode": "agentless",
            "probe": {
                "os_family": "ubuntu",
                "os_name": "Ubuntu",
                "os_version": "24.04",
                "kernel_version": "6.8.0",
                "arch": "amd64",
                "init_system": "systemd",
                "capabilities": {},
            },
            "lynis": {
                "executed": True,
                "lynis_version": "3.1.4",
                "report_dat": "lynis_version=3.1.4\nhardening_index=80\n",
            },
        },
    )
    assert s2.status_code == 201

    # Paginated page of limit=1 MUST still return fleet-wide SQL summary across BOTH hosts!
    hosts_page = await api_client.get("/api/v1/hosts?limit=1&offset=0", headers=view_hdr)
    assert hosts_page.status_code == 200
    body = hosts_page.json()
    assert len(body["items"]) == 1
    assert body["total"] == 2
    assert body["summary"]["total_hosts"] == 2
    assert body["summary"]["eol_hosts"] == 1
    assert body["summary"]["avg_hardening_index"] == 70.0

    # PATCH /hosts/{id}: viewer 403, operator succeeds
    assert (
        await api_client.patch(
            f"/api/v1/hosts/{h1_id}",
            headers=view_hdr,
            json={"environment": "dmz"},
        )
    ).status_code == 403
    patched = await api_client.patch(
        f"/api/v1/hosts/{h1_id}",
        headers=op_hdr,
        json={"hostname": "srv-kpi-01-renamed.internal", "environment": "dmz"},
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["hostname"] == "srv-kpi-01-renamed.internal"
    assert patched.json()["environment"] == "dmz"

    # DELETE /hosts/{id}: operator 403, admin 204 with clean FK cleanup
    assert (await api_client.delete(f"/api/v1/hosts/{h1_id}", headers=op_hdr)).status_code == 403
    deleted = await api_client.delete(f"/api/v1/hosts/{h1_id}", headers=admin_hdr)
    assert deleted.status_code == 204
    assert (await api_client.get(f"/api/v1/hosts/{h1_id}", headers=admin_hdr)).status_code == 404

    async with app_instance.state.session_factory() as session:
        actions = list((await session.execute(select(AuditLog.action))).scalars().all())
    assert "host.updated" in actions
    assert "host.deleted" in actions


async def test_enrollment_tokens_and_tool_bundles_crud(
    api_client: httpx.AsyncClient,
) -> None:
    """Verify GET/DELETE /enrollments/tokens and GET/PATCH /bundles lifecycle & RBAC."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    op_tok = await login_as(api_client, "operator_u", "OperPass!123")
    view_tok = await login_as(api_client, "viewer_u", "ViewPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    op_hdr = {"Authorization": f"Bearer {op_tok}"}
    view_hdr = {"Authorization": f"Bearer {view_tok}"}

    # Enrollment tokens list & revoke
    t1 = await api_client.post(
        "/api/v1/enrollments/tokens",
        headers=op_hdr,
        json={"label": "tok-revoke-me", "environment": "staging", "ttl_minutes": 60},
    )
    assert t1.status_code == 201
    tok_id = t1.json()["id"]
    tok_plain = t1.json()["enrollment_token"]

    assert (await api_client.get("/api/v1/enrollments/tokens", headers=view_hdr)).status_code == 403
    toks = await api_client.get("/api/v1/enrollments/tokens?limit=10&offset=0", headers=op_hdr)
    assert toks.status_code == 200, toks.text
    assert toks.json()["total"] == 1
    item = toks.json()["items"][0]
    assert item["id"] == tok_id
    assert item["status"] == "active"
    assert "token_hash" not in item
    assert "enrollment_token" not in item

    del_tok = await api_client.delete(f"/api/v1/enrollments/tokens/{tok_id}", headers=op_hdr)
    assert del_tok.status_code == 204
    reg_revoked = await api_client.post(
        "/api/v1/enrollments/register",
        json={
            "enrollment_token": tok_plain,
            "hostname": "srv-revoked-tok",
            "machine_id_hash": sha256_hex("srv-revoked-tok"),
            "os_family": "debian",
            "os_name": "Debian",
            "os_version": "12",
            "kernel_version": "6.1.0",
            "arch": "amd64",
            "init_system": "systemd",
            "connectivity_mode": "lan",
        },
    )
    assert reg_revoked.status_code == 401

    # Tool bundles list (viewer+) and PATCH is_active (admin only)
    reg_b = await api_client.post(
        "/api/v1/bundles/register",
        headers=op_hdr,
        data={"tool_name": "lynis", "version": "3.1.9", "arch": "noarch"},
        files={"file": ("lynis-3.1.9.tar.gz", _minimal_tar_gz(b"lynis"), "application/gzip")},
    )
    assert reg_b.status_code == 201

    listed_b = await api_client.get("/api/v1/bundles?limit=10&offset=0", headers=view_hdr)
    assert listed_b.status_code == 200, listed_b.text
    assert listed_b.json()["total"] == 1
    bundle_id = listed_b.json()["items"][0]["id"]
    assert listed_b.json()["items"][0]["is_active"] is True

    assert (
        await api_client.patch(
            f"/api/v1/bundles/{bundle_id}",
            headers=op_hdr,
            json={"is_active": False},
        )
    ).status_code == 403
    deactivated = await api_client.patch(
        f"/api/v1/bundles/{bundle_id}",
        headers=admin_hdr,
        json={"is_active": False},
    )
    assert deactivated.status_code == 200, deactivated.text
    assert deactivated.json()["is_active"] is False
    assert (
        await api_client.get("/api/v1/bundles/lynis/3.1.9/manifest", headers=view_hdr)
    ).status_code == 404


async def test_patch_plan_gpg_precheck_failed_dry_run_cancel_wave_count_and_mcp(
    api_client: httpx.AsyncClient,
) -> None:
    """Verify gpg_verified precheck, FAILED_DRY_RUN, cancel, wave count check, and MCP HTML/2.0."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    op_tok = await login_as(api_client, "operator_u", "OperPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    op_hdr = {"Authorization": f"Bearer {op_tok}"}

    async def enroll_with_gpg(name: str, gpg_ok: bool | None) -> tuple[str, dict[str, str]]:
        t = await api_client.post(
            "/api/v1/enrollments/tokens",
            headers=op_hdr,
            json={"label": name, "environment": "prod", "ttl_minutes": 30},
        )
        r = await api_client.post(
            "/api/v1/enrollments/register",
            json={
                "enrollment_token": t.json()["enrollment_token"],
                "hostname": name,
                "machine_id_hash": sha256_hex(name),
                "os_family": "debian",
                "os_name": "Debian GNU/Linux",
                "os_version": "12",
                "kernel_version": "6.1.0",
                "arch": "amd64",
                "init_system": "systemd",
                "connectivity_mode": "lan",
            },
        )
        hid = r.json()["host_id"]
        ahdr = {"Authorization": f"Bearer {r.json()['agent_credential']}"}
        snap = await api_client.post(
            "/api/v1/snapshots",
            headers=ahdr,
            json={
                "host_id": hid,
                "collected_at": datetime.now(UTC).isoformat(),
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
                "repos": {"access_ok": True, "gpg_verified": gpg_ok, "configured_sources": []},
            },
        )
        assert snap.status_code == 201
        return hid, ahdr

    bad_gpg_id, _ = await enroll_with_gpg("srv-gpg-bad", False)
    null_gpg_id, _ = await enroll_with_gpg("srv-gpg-null", None)
    good_id, good_hdr = await enroll_with_gpg("srv-gpg-ok", True)

    # 1. gpg_verified=False and gpg_verified=None both fail-closed to FAILED_PRECHECK
    for target_id, plan_title in (
        (bad_gpg_id, "Blocked GPG Plan"),
        (null_gpg_id, "Blocked Null GPG Plan"),
    ):
        blocked_plan = await api_client.post(
            "/api/v1/patching/plans",
            headers={**op_hdr, "Idempotency-Key": str(uuid4())},
            json={
                "title": plan_title,
                "target_host_ids": [target_id],
                "packages": ["openssl"],
            },
        )
        assert blocked_plan.status_code == 201
        assert blocked_plan.json()["status"] == "FAILED_PRECHECK"

    # 2. Failed agent dry-run transitions plan to FAILED_DRY_RUN
    fail_dr_plan = await api_client.post(
        "/api/v1/patching/plans",
        headers={**op_hdr, "Idempotency-Key": str(uuid4())},
        json={"title": "Fail Dry Run Plan", "target_host_ids": [good_id], "packages": ["openssl"]},
    )
    assert fail_dr_plan.status_code == 201
    fdr_id = fail_dr_plan.json()["id"]
    dr_fail = await api_client.post(
        f"/api/v1/agents/{good_id}/patch-jobs/{fdr_id}/result",
        headers=good_hdr,
        json={
            "mode": "dry_run",
            "status": "failed_dry_run",
            "succeeded": False,
            "repo_verified": True,
            "detail": "dependency conflict",
        },
    )
    assert dr_fail.status_code == 200
    assert dr_fail.json()["status"] == "FAILED_DRY_RUN"

    # 3. Cancel active plan works, cancelling terminal FAILED_DRY_RUN returns 409
    assert (
        await api_client.post(
            f"/api/v1/patching/plans/{fdr_id}/cancel",
            headers=op_hdr,
            json={"rationale": "Cannot cancel terminal"},
        )
    ).status_code == 409

    cancel_plan = await api_client.post(
        "/api/v1/patching/plans",
        headers={**op_hdr, "Idempotency-Key": str(uuid4())},
        json={"title": "Cancel Me Plan", "target_host_ids": [good_id], "packages": ["openssl"]},
    )
    c_id = cancel_plan.json()["id"]
    cancelled = await api_client.post(
        f"/api/v1/patching/plans/{c_id}/cancel",
        headers=op_hdr,
        json={"rationale": "Change window postponed"},
    )
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["status"] == "CANCELLED"

    # 4. report_wave_health rejects mismatched host count (422)
    wave_plan = await api_client.post(
        "/api/v1/patching/plans",
        headers={**op_hdr, "Idempotency-Key": str(uuid4())},
        json={
            "title": "Wave Count Plan",
            "target_host_ids": [good_id],
            "packages": ["openssl"],
            "canary_percent": 100,
            "max_wave_percent": 100,
        },
    )
    wp_id = wave_plan.json()["id"]
    await api_client.post(
        f"/api/v1/patching/plans/{wp_id}/dry-run",
        headers=op_hdr,
        json={"outcomes": [{"host_id": good_id, "succeeded": True, "repo_verified": True}]},
    )
    await api_client.post(
        f"/api/v1/patching/plans/{wp_id}/decision",
        headers=admin_hdr,
        json={"decision": "approved", "rationale": "Approve wave count test"},
    )
    await api_client.post(f"/api/v1/patching/plans/{wp_id}/execute", headers=op_hdr)
    bad_wave = await api_client.post(
        f"/api/v1/patching/plans/{wp_id}/wave-report",
        headers=op_hdr,
        json={"wave_number": 1, "healthy_hosts": 5, "failed_hosts": 0},
    )
    assert bad_wave.status_code == 422

    # 5. MCP export_host_report supports html & JSON-RPC notification returns 202 empty
    mcp_html = await api_client.post(
        "/api/v1/mcp",
        headers=op_hdr,
        json={
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "export_host_report",
                "arguments": {"host_id": good_id, "report_format": "html"},
            },
        },
    )
    assert mcp_html.status_code == 200
    assert "result" in mcp_html.json(), mcp_html.text
    assert "<html" in mcp_html.json()["result"]["structuredContent"]["content"].lower()

    mcp_notif = await api_client.post(
        "/api/v1/mcp",
        headers=op_hdr,
        json={"jsonrpc": "2.0", "method": "ping", "params": {}},
    )
    assert mcp_notif.status_code == 202
    assert mcp_notif.content == b""


async def test_tool_bundle_d05_non_admin_overwrite_denied_and_filename_cleanup(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
    test_settings: Settings,
) -> None:
    """REQ-004 D-05 OPT-A: Non-admin overwrite/reactivation -> 403 + WORM; admin cleans old file."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    op_tok = await login_as(api_client, "operator_u", "OperPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    op_hdr = {"Authorization": f"Bearer {op_tok}"}

    v1_bytes = _minimal_tar_gz(b"lynis-original-v1")
    v2_bytes = _minimal_tar_gz(b"lynis-admin-replaced-v2")
    rogue_bytes = _minimal_tar_gz(b"lynis-operator-rogue")

    # 1. Operator can register a NEW bundle (OPERATOR_OR_ADMIN preserved)
    created = await api_client.post(
        "/api/v1/bundles/register",
        headers=op_hdr,
        data={"tool_name": "lynis", "version": "3.2.9", "arch": "noarch"},
        files={"file": ("lynis-3.2.9-v1.tar.gz", v1_bytes, "application/gzip")},
    )
    assert created.status_code == 201, created.text
    v1_path = Path(test_settings.hostgrid_bundles_dir) / "lynis/3.2.9/noarch/lynis-3.2.9-v1.tar.gz"
    assert v1_path.is_file() and v1_path.read_bytes() == v1_bytes

    # 2. Admin deactivates bundle
    listed = await api_client.get("/api/v1/bundles", headers=admin_hdr)
    bundle_id = listed.json()["items"][0]["id"]
    deact = await api_client.patch(
        f"/api/v1/bundles/{bundle_id}",
        headers=admin_hdr,
        json={"is_active": False},
    )
    assert deact.status_code == 200 and deact.json()["is_active"] is False

    # 3. Operator trying to overwrite or reactivate existing (tool, version, arch) gets 403
    denied = await api_client.post(
        "/api/v1/bundles/register",
        headers=op_hdr,
        data={"tool_name": "lynis", "version": "3.2.9", "arch": "noarch"},
        files={"file": ("lynis-3.2.9-v1.tar.gz", rogue_bytes, "application/gzip")},
    )
    assert denied.status_code == 403, denied.text
    assert v1_path.read_bytes() == v1_bytes

    async with app_instance.state.session_factory() as session:
        row = (
            await session.execute(
                select(ToolBundle).where(
                    ToolBundle.tool_name == "lynis",
                    ToolBundle.version == "3.2.9",
                    ToolBundle.arch == "noarch",
                )
            )
        ).scalar_one()
        assert row.is_active is False
        assert row.sha256 == sha256_hex(v1_bytes)
        denials = (
            await session.execute(
                select(AuditLog).where(AuditLog.action == "bundle.register_denied")
            )
        ).scalars().all()
        assert len(denials) == 1
        assert denials[0].actor_username == "operator_u"
        assert denials[0].resource_id == "lynis:3.2.9:noarch"

    # 4. Admin replaces existing bundle with a different filename -> cleans superseded file on disk
    replaced = await api_client.post(
        "/api/v1/bundles/register",
        headers=admin_hdr,
        data={"tool_name": "lynis", "version": "3.2.9", "arch": "noarch"},
        files={"file": ("lynis-3.2.9-v2.tar.gz", v2_bytes, "application/gzip")},
    )
    assert replaced.status_code == 201, replaced.text
    v2_path = Path(test_settings.hostgrid_bundles_dir) / "lynis/3.2.9/noarch/lynis-3.2.9-v2.tar.gz"
    assert v2_path.is_file() and v2_path.read_bytes() == v2_bytes
    assert not v1_path.exists()

    dl = await api_client.get("/api/v1/bundles/lynis/3.2.9/download", headers=admin_hdr)
    assert dl.status_code == 200 and dl.content == v2_bytes
