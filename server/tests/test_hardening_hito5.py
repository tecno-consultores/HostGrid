"""Hito 5 hardening tests: OSHP headers, defusedxml XXE, anti-timing, pw history & Step-Up MFA."""

from __future__ import annotations

import base64
import json
import secrets
import time
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from app.core.config import Settings
from app.core.security import utc_now, verify_password_constant_time
from app.core.totp import compute_totp_code
from app.db.models import AuditLog, Host, Snapshot, User
from app.main import create_app
from app.services.cve.feed_parsers import parse_oval_feed
from app.services.eol.detector import seed_eol_catalog
from app.services.worm import verify_audit_chain
from tests.conftest import login_as


async def test_oshp_security_headers_and_production_openapi(
    api_client: httpx.AsyncClient,
) -> None:
    """Verify OSHP response headers, HSTS gate, and production OpenAPI disablement."""
    health = await api_client.get("/healthz")
    assert health.status_code == 200
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    assert health.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert "camera=()" in health.headers["permissions-policy"]
    assert "default-src 'none'" in health.headers["content-security-policy"]
    assert "strict-transport-security" not in health.headers

    # Untrusted X-Forwarded-Proto header must be ignored when trust_proxy_headers=False (SEG-10)
    spoofed_https = await api_client.get(
        "/healthz",
        headers={"X-Forwarded-Proto": "https"},
    )
    assert "strict-transport-security" not in spoofed_https.headers

    valid_keyring = json.dumps({"k1": base64.b64encode(secrets.token_bytes(32)).decode("ascii")})
    prod_settings = Settings(
        HOSTGRID_ENV="production",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        HOSTGRID_AUDIT_HMAC_KEY=secrets.token_hex(32),
        DATABASE_URL="postgresql+asyncpg://u:p@127.0.0.1:5432/hostgrid_unused",
        HOSTGRID_VAULT_KEYRING_JSON=valid_keyring,
        HOSTGRID_TRUST_PROXY_HEADERS=True,
    )
    prod_app = create_app(prod_settings)
    try:
        transport = httpx.ASGITransport(app=prod_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            https_health = await client.get(
                "/healthz",
                headers={"X-Forwarded-Proto": "https"},
            )
            assert https_health.headers["strict-transport-security"].startswith("max-age=31536000")
            unauth = await client.get("/api/v1/auth/me")
            assert unauth.status_code == 401
            assert unauth.headers["x-frame-options"] == "DENY"
            assert (await client.get("/openapi.json")).status_code == 404
            assert (await client.get("/docs")).status_code == 404
    finally:
        await prod_app.state.engine.dispose()


async def test_api_cache_control_and_html_report_csp(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """Verify /api/* Cache-Control: no-store and custom HTML report CSP preservation."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    headers = {"Authorization": f"Bearer {admin_tok}"}

    me_resp = await api_client.get("/api/v1/auth/me", headers=headers)
    assert me_resp.status_code == 200
    assert me_resp.headers["cache-control"] == "no-store"
    assert me_resp.headers["pragma"] == "no-cache"

    async with app_instance.state.session_factory() as session:
        host = Host(
            hostname="srv-oshp.internal",
            machine_id_hash="h" * 64,
            os_family="debian",
            os_name="Debian GNU/Linux",
            os_version="12",
            repo_access_ok=True,
        )
        session.add(host)
        await session.flush()
        session.add(
            Snapshot(
                host_id=host.id,
                ingestion_source="agent_push",
                collected_at=utc_now(),
            )
        )
        await session.commit()
        host_id = str(host.id)

    report = await api_client.get(
        f"/api/v1/reports/hosts/{host_id}?format=html",
        headers=headers,
    )
    assert report.status_code == 200
    csp_values = report.headers.get_list("content-security-policy")
    assert len(csp_values) == 1
    assert "style-src 'unsafe-inline'" in csp_values[0]


def test_defusedxml_rejects_xxe_and_billion_laughs() -> None:
    """Verify OVAL parser rejects DOCTYPE/ENTITY/XXE and entity expansion via defusedxml."""
    xxe_xml = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<oval_definitions><definitions>"
        "<definition id='oval:1'><metadata><title>&xxe;</title>"
        "<reference ref_id='CVE-2024-0001'/></metadata>"
        "<criteria><criterion comment='openssl is earlier than 1.2.3'/></criteria>"
        "</definition></definitions></oval_definitions>"
    )
    with pytest.raises(Exception) as xx_exc:
        parse_oval_feed(xxe_xml, default_ecosystem="Debian:12")
    assert "unsafe_xml" in str(getattr(xx_exc.value, "error_type", ""))

    billion_xml = (
        '<?xml version="1.0"?>'
        "<!DOCTYPE lolz ["
        '<!ENTITY lol "lol">'
        '<!ENTITY lol2 "&lol;&lol;&lol;&lol;">'
        "]><oval_definitions>&lol2;</oval_definitions>"
    )
    with pytest.raises(Exception) as bomb_exc:
        parse_oval_feed(billion_xml, default_ecosystem="Debian:12")
    assert "unsafe_xml" in str(getattr(bomb_exc.value, "error_type", ""))

    with pytest.raises(Exception) as bad_exc:
        parse_oval_feed(
            "<oval_definitions><unclosed></oval_definitions>",
            default_ecosystem="Debian:12",
        )
    assert "invalid_cve_feed" in str(getattr(bad_exc.value, "error_type", ""))


async def test_constant_time_verify_and_password_history_depth_5(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """Verify dummy Argon2id execution and 5-generation password reuse rejection."""
    assert verify_password_constant_time("anything", None) is False
    bad_login = await api_client.post(
        "/api/v1/auth/login",
        json={"username": "no_such_user_xx", "password": "WrongPassword!9"},
    )
    assert bad_login.status_code == 401

    op_tok = await login_as(api_client, "operator_u", "OperPass!123")
    current_pw = "OperPass!123"
    seed_pw = "OperPassSeed00!16"
    first_rot = await api_client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {op_tok}"},
        json={"current_password": current_pw, "new_password": seed_pw},
    )
    assert first_rot.status_code == 200, first_rot.text
    op_tok = first_rot.json()["access_token"]
    current_pw = seed_pw

    rotated_pws = [
        "OperPassRot01!16",
        "OperPassRot02!16",
        "OperPassRot03!16",
        "OperPassRot04!16",
        "OperPassRot05!16",
    ]
    for next_pw in rotated_pws:
        res = await api_client.post(
            "/api/v1/auth/change-password",
            headers={"Authorization": f"Bearer {op_tok}"},
            json={"current_password": current_pw, "new_password": next_pw},
        )
        assert res.status_code == 200, res.text
        op_tok = res.json()["access_token"]
        current_pw = next_pw

    # Reusing any of the last 5 hashes must be rejected (422)
    for blocked_pw in rotated_pws:
        reuse = await api_client.post(
            "/api/v1/auth/change-password",
            headers={"Authorization": f"Bearer {op_tok}"},
            json={"current_password": current_pw, "new_password": blocked_pw},
        )
        assert reuse.status_code == 422, f"{blocked_pw} should be blocked"
        assert reuse.json()["type"] == "urn:hostgrid:error:password_reuse"

    # Seed password is now 6 generations old -> allowed again after window shifts
    allow_old = await api_client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {op_tok}"},
        json={"current_password": current_pw, "new_password": seed_pw},
    )
    assert allow_old.status_code == 200

    async with app_instance.state.session_factory() as session:
        user_row = (
            await session.execute(select(User).where(User.username == "operator_u"))
        ).scalar_one()
        assert len(user_row.password_history_json) == 5


async def _enroll_and_confirm_mfa(
    client: httpx.AsyncClient,
    token: str,
) -> tuple[str, list[str], str, int]:
    enroll = await client.post(
        "/api/v1/auth/mfa/enroll",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert enroll.status_code == 200
    secret_b32 = enroll.json()["secret_b32"]
    base_ts = int(time.time())
    code_now = compute_totp_code(secret_b32, for_time=base_ts)
    confirm = await client.post(
        "/api/v1/auth/mfa/confirm",
        headers={"Authorization": f"Bearer {token}"},
        json={"code": code_now},
    )
    assert confirm.status_code == 200
    data = confirm.json()
    return data["session"]["access_token"], list(data["recovery_codes"]), secret_b32, base_ts


async def _create_ready_patch_plan(
    client: httpx.AsyncClient,
    maker_token: str,
    host_id: str,
) -> str:
    plan_resp = await client.post(
        "/api/v1/patching/plans",
        headers={
            "Authorization": f"Bearer {maker_token}",
            "Idempotency-Key": str(uuid4()),
        },
        json={
            "title": "Hito5 Step-Up Patch Plan",
            "target_host_ids": [host_id],
            "packages": ["openssl"],
            "canary_percent": 50,
            "max_wave_percent": 50,
            "safe_mode_enabled": True,
            "max_failed_hosts": 0,
            "rollback_on_unreachable": True,
        },
    )
    assert plan_resp.status_code == 201
    plan_id: str = plan_resp.json()["id"]
    dry_resp = await client.post(
        f"/api/v1/patching/plans/{plan_id}/dry-run",
        headers={"Authorization": f"Bearer {maker_token}"},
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
    assert dry_resp.status_code == 200
    assert dry_resp.json()["status"] == "PENDING_APPROVAL"
    return plan_id


async def test_step_up_mfa_enforced_on_governance_and_vault(
    api_client: httpx.AsyncClient,
    app_instance: FastAPI,
) -> None:
    """Verify X-HostGrid-StepUp-Code enforcement, replay guard, and WORM audit on critical ops."""
    async with app_instance.state.session_factory() as session:
        await seed_eol_catalog(session)
        host = Host(
            hostname="srv-stepup.internal",
            machine_id_hash="s" * 64,
            os_family="debian",
            os_name="Debian GNU/Linux",
            os_version="12",
            repo_access_ok=True,
            gpg_verified=True,
        )
        session.add(host)
        await session.flush()
        session.add(
            Snapshot(
                host_id=host.id,
                ingestion_source="agent_push",
                collected_at=utc_now(),
            )
        )
        await session.commit()
        host_id = str(host.id)

    op_tok = await login_as(api_client, "operator_u", "OperPass!123")
    plan_id = await _create_ready_patch_plan(api_client, op_tok, host_id)

    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    admin_tok, admin_recovery, admin_secret, admin_ts = await _enroll_and_confirm_mfa(
        api_client, admin_tok
    )

    # 1. Missing Step-Up header -> 403 step_up_mfa_required
    missing_hdr = await api_client.post(
        f"/api/v1/patching/plans/{plan_id}/decision",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={"decision": "approved", "rationale": "Approve via step-up MFA test"},
    )
    assert missing_hdr.status_code == 403
    assert missing_hdr.json()["type"] == "urn:hostgrid:error:step_up_mfa_required"

    # 2. Invalid Step-Up code -> 403 step_up_mfa_invalid
    bad_hdr = await api_client.post(
        f"/api/v1/patching/plans/{plan_id}/decision",
        headers={
            "Authorization": f"Bearer {admin_tok}",
            "X-HostGrid-StepUp-Code": "000000",
        },
        json={"decision": "approved", "rationale": "Approve via step-up MFA test"},
    )
    assert bad_hdr.status_code == 403
    assert bad_hdr.json()["type"] == "urn:hostgrid:error:step_up_mfa_invalid"

    # 3. Single-use recovery code succeeds for decision -> replay fails on Vault
    approve_ok = await api_client.post(
        f"/api/v1/patching/plans/{plan_id}/decision",
        headers={
            "Authorization": f"Bearer {admin_tok}",
            "X-HostGrid-StepUp-Code": admin_recovery[0],
        },
        json={"decision": "approved", "rationale": "Approved with single-use step-up code"},
    )
    assert approve_ok.status_code == 200
    assert approve_ok.json()["status"] == "APPROVED"

    replay_recovery = await api_client.post(
        "/api/v1/vault/rotate-secrets",
        headers={
            "Authorization": f"Bearer {admin_tok}",
            "X-HostGrid-StepUp-Code": admin_recovery[0],
        },
    )
    assert replay_recovery.status_code == 403
    assert replay_recovery.json()["type"] == "urn:hostgrid:error:step_up_mfa_invalid"

    # 4. Next-step TOTP code succeeds for Vault secret rotation and cannot be replayed
    next_step_totp = compute_totp_code(admin_secret, for_time=admin_ts + 30)
    vault_ok = await api_client.post(
        "/api/v1/vault/rotate-secrets",
        headers={
            "Authorization": f"Bearer {admin_tok}",
            "X-HostGrid-StepUp-Code": next_step_totp,
        },
    )
    assert vault_ok.status_code == 200

    replay_totp = await api_client.post(
        "/api/v1/vault/rotate-secrets",
        headers={
            "Authorization": f"Bearer {admin_tok}",
            "X-HostGrid-StepUp-Code": next_step_totp,
        },
    )
    assert replay_totp.status_code == 403
    assert replay_totp.json()["type"] == "urn:hostgrid:error:step_up_mfa_invalid"

    # 5. Operator with MFA enabled requires Step-Up TOTP for canary execute
    op_tok, _op_recovery, op_secret, op_ts = await _enroll_and_confirm_mfa(api_client, op_tok)
    exec_missing = await api_client.post(
        f"/api/v1/patching/plans/{plan_id}/execute",
        headers={"Authorization": f"Bearer {op_tok}"},
    )
    assert exec_missing.status_code == 403

    op_next_totp = compute_totp_code(op_secret, for_time=op_ts + 30)
    exec_ok = await api_client.post(
        f"/api/v1/patching/plans/{plan_id}/execute",
        headers={
            "Authorization": f"Bearer {op_tok}",
            "X-HostGrid-StepUp-Code": op_next_totp,
        },
    )
    assert exec_ok.status_code == 200
    assert exec_ok.json()["status"] == "CANARY_WAVE"

    async with app_instance.state.session_factory() as session:
        stepup_logs = (
            await session.execute(
                select(AuditLog).where(AuditLog.action == "auth.step_up_mfa_verified")
            )
        ).scalars().all()
        assert len(stepup_logs) == 3
        verification = await verify_audit_chain(session)
        assert verification.valid is True
