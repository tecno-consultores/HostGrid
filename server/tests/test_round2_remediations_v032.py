# SPDX-License-Identifier: GPL-3.0-only
"""Round 2 remediation behavioral tests: H-01, H-04, H-05, H-06, and H-09."""

from __future__ import annotations

import json
import secrets
from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.core.errors import DomainError
from app.core.rbac import ActorContext, Role
from app.core.security import sha256_hex, utc_now
from app.core.vault import VaultCryptoEnvelope
from app.db.models import (
    AlertWebhook,
    AuditLog,
    Host,
    IdempotencyRecord,
    PatchPlan,
    User,
    WebhookOutbox,
)
from app.schemas.common import (
    normalize_cve_feed_payload,
    normalize_multiline,
    normalize_optional_blank_to_none,
    normalize_single_line,
    normalize_string_dict,
    normalize_string_list,
    sanitize_query_optional,
    sanitize_query_required,
    validate_nested_strings,
)
from app.schemas.enrollment import HeartbeatRequest
from app.schemas.host import CveAdvisoryIn, CveFeedImportRequest
from app.schemas.ops import AlertWebhookCreateRequest, AlertWebhookUpdateRequest
from app.schemas.snapshot import (
    AgentlessIngestRequest,
    LynisPayload,
    PackageItem,
    ProbePayload,
    ReposPayload,
    SnapshotCreatedResponse,
    SnapshotIngestRequest,
)
from app.services.alerts_service import (
    ALERT_WEBHOOK_VAULT_PURPOSE,
    _post_signed_payload,
    _resolve_safe_pinned_target,
    process_due_webhook_outbox,
)
from app.services.ingestion import (
    _commit_with_idempotency_race_guard,
    _persist_snapshot_pipeline,
)
from tests.conftest import login_as


def _base_probe() -> dict[str, object]:
    return {
        "os_family": "debian",
        "os_name": "Debian GNU/Linux",
        "os_version": "12",
        "kernel_version": "6.1.0-26-amd64",
        "arch": "amd64",
        "init_system": "systemd",
        "capabilities": {},
    }


async def _enroll_host(
    client: httpx.AsyncClient,
    admin_hdr: dict[str, str],
    *,
    hostname: str,
    environment: str = "prod",
) -> tuple[str, str]:
    tok_resp = await client.post(
        "/api/v1/enrollments/tokens",
        headers=admin_hdr,
        json={"label": f"r2-{hostname}", "environment": environment, "ttl_minutes": 30},
    )
    assert tok_resp.status_code == 201
    reg = await client.post(
        "/api/v1/enrollments/register",
        json={
            "enrollment_token": tok_resp.json()["enrollment_token"],
            "hostname": hostname,
            "machine_id_hash": sha256_hex(f"r2-machine-{hostname}-{secrets.token_hex(4)}"),
            "os_family": "debian",
            "os_name": "Debian GNU/Linux",
            "os_version": "12",
            "kernel_version": "6.1.0-26-amd64",
            "arch": "amd64",
            "init_system": "systemd",
            "connectivity_mode": "lan",
        },
    )
    assert reg.status_code == 201
    return str(reg.json()["host_id"]), str(reg.json()["agent_credential"])


async def test_h01_webhook_idna_port0_validation_and_outbox_isolation(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """H-01: Reject invalid IDNA/port 0 webhooks (422) and isolate legacy invalid DB rows."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    hmac_key = f"wh-secret-{secrets.token_hex(12)}"

    bad_urls = (
        f"https://{'a' * 64}.example.com/hook",
        "https://a..b/hook",
        "https://example.com:0/hook",
    )
    for bad_url in bad_urls:
        resp = await api_client.post(
            "/api/v1/alerts/webhooks",
            headers=admin_hdr,
            json={
                "name": "Invalid Hook",
                "target_url": bad_url,
                "secret": hmac_key,
                "events": ["ops.test"],
                "is_active": True,
            },
        )
        assert resp.status_code == 422, bad_url
        assert resp.json()["type"] == "urn:hostgrid:error:webhook_ssrf_blocked"

    with pytest.raises(DomainError) as dns_exc:
        await _resolve_safe_pinned_target(
            f"https://{'a' * 64}.example.com/hook",
            allow_private=False,
        )
    assert dns_exc.value.status_code == 502
    assert dns_exc.value.error_type == "urn:hostgrid:error:webhook_dns_failed"

    st, code, err = await _post_signed_payload(
        request_url="https://93.184.216.34:443/hook",
        host_header="invalid.example",
        sni_hostname=f"{'a' * 64}.example.com",
        event_type="ops.test",
        timestamp="2026-12-29T00:00:00Z",
        signature="sha256=deadbeef",
        body_bytes=b"{}",
        timeout_sec=2.0,
        transport=httpx.MockTransport(lambda _req: httpx.Response(status_code=200)),
    )
    assert st == "failed" and code is None and err is not None

    # Pre-existing invalid-IDNA DB row transitions cleanly without aborting sibling outbox items
    vault = VaultCryptoEnvelope.from_settings(app_instance.state.settings)
    now = utc_now()
    async with app_instance.state.session_factory() as session:
        admin_user = (
            await session.execute(select(User).where(User.username == "admin_u"))
        ).scalar_one()
        bad_id, ok_id = uuid4(), uuid4()
        bad_wh = AlertWebhook(
            id=bad_id,
            name="Legacy Bad IDNA",
            target_url="https://a..b/hook",
            secret_encrypted=vault.encrypt(
                hmac_key.encode(), scope=str(bad_id), purpose=ALERT_WEBHOOK_VAULT_PURPOSE
            ),
            events_json=["ops.test"],
            is_active=True,
            created_by=admin_user.id,
        )
        ok_wh = AlertWebhook(
            id=ok_id,
            name="Sibling Valid Hook",
            target_url="https://alerts.example.com/ok",
            secret_encrypted=vault.encrypt(
                hmac_key.encode(), scope=str(ok_id), purpose=ALERT_WEBHOOK_VAULT_PURPOSE
            ),
            events_json=["ops.test"],
            is_active=True,
            created_by=admin_user.id,
        )
        session.add_all([bad_wh, ok_wh])
        await session.flush()
        bad_item = WebhookOutbox(
            webhook_id=bad_id,
            event_type="ops.test",
            payload_json={"case": "bad"},
            status="pending",
            next_attempt_at=now - timedelta(seconds=10),
        )
        ok_item = WebhookOutbox(
            webhook_id=ok_id,
            event_type="ops.test",
            payload_json={"case": "ok"},
            status="pending",
            next_attempt_at=now - timedelta(seconds=5),
        )
        session.add_all([bad_item, ok_item])
        await session.commit()
        bad_item_id, ok_item_id = bad_item.id, ok_item.id

    async with app_instance.state.session_factory() as session:
        processed = await process_due_webhook_outbox(
            session,
            settings=app_instance.state.settings,
            transport=httpx.MockTransport(lambda _req: httpx.Response(status_code=200)),
        )
        assert processed == 2
        row_bad = (
            await session.execute(select(WebhookOutbox).where(WebhookOutbox.id == bad_item_id))
        ).scalar_one()
        row_ok = (
            await session.execute(select(WebhookOutbox).where(WebhookOutbox.id == ok_item_id))
        ).scalar_one()
    assert row_bad.status == "skipped_ssrf"
    assert row_ok.status == "delivered"


async def test_h04_agent_snapshot_omitting_environment_preserves_operator_environment(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """H-04: Omitting environment keeps patched host.environment and prevents prod(+10) drift."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    host_id, agent_cred = await _enroll_host(
        api_client,
        admin_hdr,
        hostname="env-preserve.internal",
        environment="staging",
    )

    patched = await api_client.patch(
        f"/api/v1/hosts/{host_id}",
        headers=admin_hdr,
        json={"environment": "dev"},
    )
    assert patched.status_code == 200 and patched.json()["environment"] == "dev"

    snap_payload: dict[str, object] = {
        "host_id": host_id,
        "collected_at": utc_now().isoformat(),
        "agent_version": "0.3.2",
        "connectivity_mode": "lan",
        "probe": _base_probe(),
        "network": {
            "listening_sockets": [
                {
                    "proto": "tcp",
                    "local_addr": "0.0.0.0",  # noqa: S104
                    "port": 23,
                    "process": "telnetd",
                    "pid": 200,
                }
            ]
        },
        "sysctl": {"net.ipv4.ip_forward": "1"},
    }
    snap1 = await api_client.post(
        "/api/v1/snapshots",
        headers={"Authorization": f"Bearer {agent_cred}"},
        json=snap_payload,
    )
    assert snap1.status_code == 201, snap1.text
    snap1_id = snap1.json()["snapshot_id"]

    detail = await api_client.get(f"/api/v1/hosts/{host_id}", headers=admin_hdr)
    assert detail.status_code == 200 and detail.json()["environment"] == "dev"

    findings1 = await api_client.get(
        f"/api/v1/snapshots/{snap1_id}/findings",
        headers=admin_hdr,
    )
    assert findings1.status_code == 200 and findings1.json()["total"] >= 1
    for item in findings1.json()["items"]:
        assert "environment:prod(+10)" not in item["contextual_factors"]

    # Explicit environment update applies BEFORE scoring (zero cross-snapshot drift)
    snap2 = await api_client.post(
        "/api/v1/snapshots",
        headers={"Authorization": f"Bearer {agent_cred}"},
        json={**snap_payload, "environment": "prod"},
    )
    assert snap2.status_code == 201
    findings2 = await api_client.get(
        f"/api/v1/snapshots/{snap2.json()['snapshot_id']}/findings",
        headers=admin_hdr,
    )
    assert findings2.status_code == 200 and findings2.json()["total"] >= 1
    assert all(
        "environment:prod(+10)" in item["contextual_factors"]
        for item in findings2.json()["items"]
    )

    # New offline host omitting environment defaults cleanly to "prod"
    async with app_instance.state.session_factory() as session:
        offline_actor = ActorContext(actor_id=None, username="offline_op", role=Role.OPERATOR)
        offline_payload = SnapshotIngestRequest.model_validate(
            {
                "hostname": "offline-default-env.internal",
                "machine_id_hash": sha256_hex("offline-default-env-machine"),
                "collected_at": utc_now().isoformat(),
                "agent_version": "0.3.2",
                "connectivity_mode": "airgapped",
                "probe": _base_probe(),
            }
        )
        created_offline, replayed = await _persist_snapshot_pipeline(
            session,
            payload=offline_payload,
            actor=offline_actor,
            ingestion_source="offline_bundle",
        )
        assert replayed is False
        offline_host = (
            await session.execute(select(Host).where(Host.id == created_offline.host_id))
        ).scalar_one()
        assert offline_host.environment == "prod"


async def test_h05_idempotent_snapshot_replay_does_not_duplicate_webhooks(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """H-05: Replaying POST /snapshots with same Idempotency-Key emits 0 duplicate alerts."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    host_id, agent_cred = await _enroll_host(
        api_client, admin_hdr, hostname="idem-alert.internal", environment="prod"
    )
    agent_hdr = {"Authorization": f"Bearer {agent_cred}"}

    wh = await api_client.post(
        "/api/v1/alerts/webhooks",
        headers=admin_hdr,
        json={
            "name": "Idem Outbox Hook",
            "target_url": "https://siem.example.com/idem-events",
            "secret": f"idem-secret-{secrets.token_hex(12)}",
            "events": ["cve.critical_exposed", "hardening.score_drop"],
            "is_active": True,
        },
    )
    assert wh.status_code == 201

    cve_sync = await api_client.post(
        "/api/v1/cves/sync-feed",
        headers=admin_hdr,
        json={
            "advisories": [
                {
                    "cve_id": "CVE-2026-5555",
                    "ecosystem": "Debian:12",
                    "package_name": "openssh-server",
                    "fixed_version": "1:9.9p1-1",
                    "advisory_status": "affected",
                    "base_severity": "critical",
                    "cvss_score": 9.8,
                    "source_feed": "osv",
                    "summary": "Critical SSH vuln",
                }
            ]
        },
    )
    assert cve_sync.status_code == 200

    base_snap: dict[str, object] = {
        "host_id": host_id,
        "collected_at": utc_now().isoformat(),
        "agent_version": "0.3.2",
        "connectivity_mode": "lan",
        "probe": _base_probe(),
        "lynis": {
            "executed": True,
            "lynis_version": "3.1.4",
            "report_dat": "lynis_version=3.1.4\nhardening_index=85\n",
        },
    }
    first = await api_client.post("/api/v1/snapshots", headers=agent_hdr, json=base_snap)
    assert first.status_code == 201

    idem_key = str(uuid4())
    drop_snap = {
        **base_snap,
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
        "lynis": {
            "executed": True,
            "lynis_version": "3.1.4",
            "report_dat": "lynis_version=3.1.4\nhardening_index=60\n",
        },
    }
    r1 = await api_client.post(
        "/api/v1/snapshots",
        headers={**agent_hdr, "Idempotency-Key": idem_key},
        json=drop_snap,
    )
    r2 = await api_client.post(
        "/api/v1/snapshots",
        headers={**agent_hdr, "Idempotency-Key": idem_key},
        json=drop_snap,
    )
    assert r1.status_code == 201 and r2.status_code == 201
    assert r1.json()["snapshot_id"] == r2.json()["snapshot_id"]

    async with app_instance.state.session_factory() as session:
        outbox_events = list(
            (await session.execute(select(WebhookOutbox.event_type))).scalars().all()
        )
    assert outbox_events.count("cve.critical_exposed") == 1
    assert outbox_events.count("hardening.score_drop") == 1

    # Also verify concurrent IntegrityError race recovery returns (cached, True)
    race_key = str(uuid4())
    cached_resp = SnapshotCreatedResponse.model_validate(r1.json())
    async with app_instance.state.session_factory() as session:
        session.add(
            IdempotencyRecord(
                idempotency_key=race_key,
                endpoint="POST /api/v1/snapshots",
                actor_scope=f"host:{host_id}",
                status_code=201,
                response_json=cached_resp.model_dump(mode="json"),
            )
        )
        await session.commit()

        orig_commit = session.commit
        session.commit = AsyncMock(
            side_effect=IntegrityError("dup", {}, Exception("unique"))
        )
        try:
            recovered, is_replayed = await _commit_with_idempotency_race_guard(
                session,
                response=cached_resp,
                idempotency_meta=(race_key, "POST /api/v1/snapshots", f"host:{host_id}"),
            )
        finally:
            session.commit = orig_commit
    assert is_replayed is True
    assert recovered.snapshot_id == cached_resp.snapshot_id


async def test_h06_agent_apply_persists_rollback_coverage_in_db_response_and_worm(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """H-06: Persist rollback_coverage in wave_host_results, GET plan wave_reports, and WORM."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    op_tok = await login_as(api_client, "operator_u", "OperPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    op_hdr = {"Authorization": f"Bearer {op_tok}"}

    host_id, agent_cred = await _enroll_host(
        api_client, admin_hdr, hostname="patch-cov.internal", environment="prod"
    )
    agent_hdr = {"Authorization": f"Bearer {agent_cred}"}

    snap = await api_client.post(
        "/api/v1/snapshots",
        headers=agent_hdr,
        json={
            "host_id": host_id,
            "collected_at": utc_now().isoformat(),
            "agent_version": "0.3.2",
            "connectivity_mode": "lan",
            "probe": _base_probe(),
            "repos": {"access_ok": True, "gpg_verified": True, "configured_sources": []},
        },
    )
    assert snap.status_code == 201

    plan = await api_client.post(
        "/api/v1/patching/plans",
        headers={**op_hdr, "Idempotency-Key": str(uuid4())},
        json={
            "title": "Rollback Coverage Persistence Plan",
            "target_host_ids": [host_id],
            "packages": ["openssl"],
            "canary_percent": 100,
            "max_wave_percent": 100,
        },
    )
    assert plan.status_code == 201
    plan_id = plan.json()["id"]

    dr = await api_client.post(
        f"/api/v1/agents/{host_id}/patch-jobs/{plan_id}/result",
        headers=agent_hdr,
        json={
            "mode": "dry_run",
            "status": "dry_run_only",
            "succeeded": True,
            "repo_verified": True,
            "planned_changes_count": 1,
        },
    )
    assert dr.status_code == 200
    assert (
        await api_client.post(
            f"/api/v1/patching/plans/{plan_id}/decision",
            headers=admin_hdr,
            json={"decision": "approved", "rationale": "Approved for coverage check"},
        )
    ).status_code == 200
    assert (
        await api_client.post(f"/api/v1/patching/plans/{plan_id}/execute", headers=op_hdr)
    ).status_code == 200

    apply_res = await api_client.post(
        f"/api/v1/agents/{host_id}/patch-jobs/{plan_id}/result",
        headers=agent_hdr,
        json={
            "mode": "apply",
            "status": "completed",
            "succeeded": True,
            "healthy_after_patch": True,
            "rolled_back": False,
            "rollback_coverage": "partial_offline",
            "detail": "applied with partial local cache",
        },
    )
    assert apply_res.status_code == 200, apply_res.text

    fetched = await api_client.get(f"/api/v1/patching/plans/{plan_id}", headers=admin_hdr)
    assert fetched.status_code == 200
    wave_reports = fetched.json()["wave_reports"]
    assert len(wave_reports) == 1
    assert wave_reports[0]["rollback_coverage"] == {
        "by_host": {host_id: "partial_offline"},
        "summary": {"partial_offline": 1},
    }

    async with app_instance.state.session_factory() as session:
        plan_row = (
            await session.execute(select(PatchPlan).where(PatchPlan.id == UUID(plan_id)))
        ).scalar_one()
        assert plan_row.dry_run_report_json is not None
        assert (
            plan_row.dry_run_report_json["wave_host_results"]["1"][host_id]["rollback_coverage"]
            == "partial_offline"
        )
        worm_row = (
            await session.execute(
                select(AuditLog)
                .where(AuditLog.resource_id == plan_id, AuditLog.action == "patch_plan.completed")
                .order_by(AuditLog.seq_num.desc())
                .limit(1)
            )
        ).scalar_one()
        assert worm_row.details_json["rollback_coverage"] == "partial_offline"


def test_h09_common_normalizers_and_schema_edge_cases() -> None:
    """H-09: Cover all schemas/common.py helpers and strict model validation rejections."""
    assert normalize_single_line(123) == 123
    assert normalize_optional_blank_to_none(None) is None
    assert normalize_optional_blank_to_none("   ") is None
    assert normalize_optional_blank_to_none("  ok  ") == "ok"
    assert normalize_multiline(123) == 123
    assert normalize_string_list("not-a-list") == "not-a-list"
    assert normalize_string_dict("not-a-dict") == "not-a-dict"
    assert normalize_cve_feed_payload(123) == 123
    assert normalize_cve_feed_payload("{not-json") == "{not-json"
    assert sanitize_query_optional(None) is None
    assert sanitize_query_optional("   ") is None
    assert sanitize_query_optional("  debian  ") == "debian"
    assert sanitize_query_required("  openssl  ") == "openssl"
    validate_nested_strings({"k": [1, "line1\nline2", {2: "ok"}]})

    with pytest.raises(DomainError) as q_opt_exc:
        sanitize_query_optional("bad\x00val")
    assert q_opt_exc.value.status_code == 422

    with pytest.raises(DomainError) as q_req_exc:
        sanitize_query_required("bad\x00val")
    assert q_req_exc.value.status_code == 422

    for bad_pkg_kwargs in (
        {"source_package": "pkg\x00src"},
        {"epoch": "1\x00"},
        {"release": "deb12\x00"},
    ):
        with pytest.raises(ValidationError):
            PackageItem.model_validate(
                {"package_manager": "dpkg", "name": "openssl", "version": "3.0", **bad_pkg_kwargs}
            )

    with pytest.raises(ValidationError):
        ReposPayload(configured_sources=["deb https://ok.example\x00 main"])
    with pytest.raises(ValidationError):
        LynisPayload(lynis_version="3.1\x00")
    with pytest.raises(ValidationError):
        HeartbeatRequest(agent_version="0.3.2", lynis_version="3.1\x00")
    with pytest.raises(ValidationError):
        HeartbeatRequest(agent_version="0.3.2", last_scan_at="2026-12-29\x00")
    with pytest.raises(ValidationError):
        CveAdvisoryIn(
            cve_id="CVE-2026-0001",
            ecosystem="Debian:12",
            package_name="openssl",
            fixed_version="1.0\x00",
        )
    with pytest.raises(ValidationError):
        CveAdvisoryIn(
            cve_id="CVE-2026-0001",
            ecosystem="Debian:12",
            package_name="openssl",
            references=["https://example.com/\x00ref"],
        )
    for bad_feed_payload in (
        "   ",
        '{"vulns":[{"id":"CVE-2026-0001\x00"}]}',
        '{"vulns":[{"summary":"leaf\\u0000nul"}]}',
        '{"bad\\u0000key": []}',
    ):
        with pytest.raises(ValidationError):
            CveFeedImportRequest(feed_format="osv", payload=bad_feed_payload)

    blank_val = " " * 20
    with pytest.raises(ValidationError):
        AlertWebhookCreateRequest.model_validate(
            {
                "name": "Valid Name",
                "target_url": "https://hooks.example.com/ok",
                "secret": blank_val,
                "events": ["ops.test"],
            }
        )
    with pytest.raises(ValidationError):
        AlertWebhookUpdateRequest.model_validate(
            {"secret": f"valid-prefix-{secrets.token_hex(6)}\x00"}
        )

    probe = ProbePayload(os_name="Debian", os_version="12", kernel_version="6.1")
    for snap_kwargs in (
        {"hostname": "srv\x00bad"},
        {"sysctl": {"net.ipv4\x00": "0"}},
        {"sysctl": {"net.ipv4.ip_forward": "0\x00"}},
    ):
        with pytest.raises(ValidationError):
            SnapshotIngestRequest.model_validate(
                {
                    "collected_at": utc_now().isoformat(),
                    "agent_version": "0.3.2",
                    "probe": probe.model_dump(),
                    **snap_kwargs,
                }
            )
    with pytest.raises(ValidationError):
        AgentlessIngestRequest(
            hostname="srv-ok",
            machine_id_hash="a" * 64,
            collected_at=utc_now(),
            probe=probe,
            sysctl={"k": "v\x00"},
        )


async def test_h09_rest_and_mcp_reject_whitespace_fullwidth_and_nul_bytes(
    api_client: httpx.AsyncClient,
) -> None:
    """H-09: Reject whitespace-only, fullwidth @ email bypass, and NUL bytes on REST & MCP."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    host_id, agent_cred = await _enroll_host(api_client, admin_hdr, hostname="h09-srv.internal")

    snap = await api_client.post(
        "/api/v1/snapshots",
        headers={"Authorization": f"Bearer {agent_cred}"},
        json={
            "host_id": host_id,
            "collected_at": utc_now().isoformat(),
            "agent_version": "0.3.2",
            "probe": _base_probe(),
        },
    )
    assert snap.status_code == 201
    snap_id = snap.json()["snapshot_id"]

    # Whitespace-only & fullwidth @ email bypass -> 422
    assert (
        await api_client.post(
            "/api/v1/users",
            headers=admin_hdr,
            json={
                "username": "   ",
                "email": "ok@example.local",
                "password": f"ValidPass-{secrets.token_hex(8)}!",
                "role": "viewer",
            },
        )
    ).status_code == 422
    assert (
        await api_client.post(
            "/api/v1/users",
            headers=admin_hdr,
            json={
                "username": "fullwidth_u",
                "email": "alice@foo\uff20bar.com",
                "password": f"ValidPass-{secrets.token_hex(8)}!",
                "role": "viewer",
            },
        )
    ).status_code == 422
    assert (
        await api_client.patch(
            f"/api/v1/hosts/{host_id}",
            headers=admin_hdr,
            json={"hostname": "   "},
        )
    ).status_code == 422

    assert CveFeedImportRequest(
        feed_format="osv",
        ecosystem="   ",
        payload='{"id":"OSV-2026-1"}',
    ).ecosystem is None

    # HTTP query params with NUL byte -> 422
    bad_query_paths = (
        "/api/v1/hosts?search=srv%00bad",
        "/api/v1/hosts?os_family=debian%00",
        f"/api/v1/hosts/{host_id}/packages?search=ssl%00",
        "/api/v1/cves/search?q=openssl%00",
        "/api/v1/eol?os_family=debian%00",
        f"/api/v1/snapshots/{snap_id}/findings?severity=high%00",
        f"/api/v1/snapshots/{snap_id}/findings?category=cve%00",
        "/api/v1/patching/plans?status=DRAFT%00",
    )
    for path in bad_query_paths:
        resp = await api_client.get(path, headers=admin_hdr)
        assert resp.status_code == 422, path

    # MCP tool filter arguments with NUL or whitespace-only -> JSON-RPC -32602
    bad_mcp_calls = (
        ("list_hosts", {"search": "srv\x00bad"}),
        ("list_snapshot_findings", {"snapshot_id": snap_id, "severity": "high\x00"}),
        ("search_cves", {"query": "   "}),
        ("list_eol_catalog", {"os_family": "debian\x00"}),
        ("list_patch_plans", {"status": "DRAFT\x00"}),
    )
    for idx, (tool_name, args) in enumerate(bad_mcp_calls, start=1):
        rpc = await api_client.post(
            "/api/v1/mcp",
            headers=admin_hdr,
            json={
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": args},
            },
        )
        assert rpc.status_code == 200
        assert rpc.json()["error"]["code"] == -32602, (tool_name, rpc.json())
        assert json.dumps(rpc.json())


class _FakeScalarResult:
    def __init__(self, value: Any) -> None:
        self._value = value

    def scalar_one_or_none(self) -> Any:
        return self._value


class _FakePgLockSession:
    def __init__(self, dialect: Any, captured_sql: list[str], return_value: Any = None) -> None:
        self.info: dict[str, Any] = {}
        self._dialect = dialect
        self._captured_sql = captured_sql
        self._return_value = return_value

    def get_bind(self) -> Any:
        return SimpleNamespace(dialect=self._dialect)

    async def execute(self, stmt: Any) -> _FakeScalarResult:
        self._captured_sql.append(str(stmt.compile(dialect=self._dialect)))
        return _FakeScalarResult(self._return_value)


class _WormOrderSession:
    def __init__(self, events: list[str]) -> None:
        self.info: dict[str, Any] = {}
        self.added: list[Any] = []
        self.sync_session = SimpleNamespace()
        self._events = events

    def get_bind(self) -> Any:
        return SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))

    async def flush(self) -> None:
        self._events.append("flush")

    async def execute(self, _stmt: Any) -> _FakeScalarResult:
        self._events.append("select_latest")
        return _FakeScalarResult(None)

    def add(self, obj: Any) -> None:
        self.added.append(obj)


@pytest.mark.asyncio
async def test_pg_row_locks_emit_for_no_key_update() -> None:
    """Prevent AB-BA PG17 deadlocks: login, MFA, and patch-plan row locks use FOR NO KEY UPDATE."""
    from sqlalchemy.dialects import postgresql

    from app.services.auth_service import _load_user_for_login
    from app.services.mfa_service import _fetch_challenge_locked, _fetch_user_locked
    from app.services.patching.service import _load_plan_or_404

    captured_sql: list[str] = []
    dialect_factory: Any = postgresql.dialect
    pg_dialect = dialect_factory()
    pg_sess: Any = _FakePgLockSession(pg_dialect, captured_sql)
    await _load_user_for_login(pg_sess, "qa_admin")
    await _fetch_challenge_locked(pg_sess, "0" * 64)
    await _fetch_user_locked(pg_sess, uuid4())
    pg_plan_sess: Any = _FakePgLockSession(pg_dialect, captured_sql, SimpleNamespace(id=uuid4()))
    await _load_plan_or_404(pg_plan_sess, uuid4(), for_update=True)

    assert len(captured_sql) == 4
    assert all("FOR NO KEY UPDATE" in sql for sql in captured_sql), captured_sql


@pytest.mark.asyncio
async def test_worm_append_flushes_pending_orm_before_advisory_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prevent AB-BA PG17 deadlocks: append_audit_log flushes pending inserts before WORM lock."""
    from app.services import worm as worm_mod

    events: list[str] = []

    async def _fake_lock(_sess: Any) -> None:
        events.append("worm_lock")

    monkeypatch.setattr(worm_mod, "_acquire_worm_lock", _fake_lock)
    monkeypatch.setattr(worm_mod, "_queue_post_commit_syslog", lambda *_a, **_kw: None)

    order_sess: Any = _WormOrderSession(events)
    await worm_mod.append_audit_log(
        order_sess,
        actor_id=None,
        actor_username="qa_admin",
        action="auth.login_success",
        resource_type="user",
        resource_id="u1",
    )
    assert events[:3] == ["flush", "worm_lock", "select_latest"]
