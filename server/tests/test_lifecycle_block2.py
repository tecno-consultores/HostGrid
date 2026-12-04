"""Tests for Block 2: JWT session lifecycle, password rotation/reset, and agent cred lifecycle."""

from __future__ import annotations

import secrets
from uuid import uuid4

import httpx
from sqlalchemy import select

from app.core.security import sha256_hex
from app.db.models import User
from tests.conftest import login_as


async def _enroll_test_host(
    client: httpx.AsyncClient,
    admin_hdr: dict[str, str],
    *,
    hostname: str,
) -> tuple[str, str]:
    tok_resp = await client.post(
        "/api/v1/enrollments/tokens",
        headers=admin_hdr,
        json={"label": f"blk2-{hostname}", "environment": "prod", "ttl_minutes": 30},
    )
    assert tok_resp.status_code == 201
    reg = await client.post(
        "/api/v1/enrollments/register",
        json={
            "enrollment_token": tok_resp.json()["enrollment_token"],
            "hostname": hostname,
            "machine_id_hash": sha256_hex(f"machine-{hostname}"),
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


async def test_jwt_logout_and_self_password_change_revokes_prior_sessions(
    api_client: httpx.AsyncClient,
) -> None:
    """Logout revokes current JTI and password change bumps token_version across all sessions."""
    tok_a = await login_as(api_client, "operator_u", "OperPass!123")
    tok_b = await login_as(api_client, "operator_u", "OperPass!123")

    me_a = await api_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok_a}"})
    assert me_a.status_code == 200

    # Logout tok_a -> JTI immediately rejected while tok_b remains valid
    logout_resp = await api_client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {tok_a}"},
    )
    assert logout_resp.status_code == 200
    assert logout_resp.json()["status"] == "logged_out"

    me_a_after = await api_client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {tok_a}"}
    )
    assert me_a_after.status_code == 401

    me_b = await api_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok_b}"})
    assert me_b.status_code == 200

    # Wrong current password -> 401
    bad_pw = await api_client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {tok_b}"},
        json={"current_password": "WrongPassword!1", "new_password": "fake-NewOperPass!456"},
    )
    assert bad_pw.status_code == 401

    # Valid password change -> returns new token and invalidates tok_b
    new_pw = f"fake-OperNew-{secrets.token_hex(6)}"
    changed = await api_client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {tok_b}"},
        json={"current_password": "OperPass!123", "new_password": new_pw},
    )
    assert changed.status_code == 200
    tok_c = str(changed.json()["access_token"])

    # Reused password (>=15 chars) -> 422 password_reuse
    reuse_pw = await api_client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {tok_c}"},
        json={"current_password": new_pw, "new_password": new_pw},
    )
    assert reuse_pw.status_code == 422
    assert reuse_pw.json()["type"] == "urn:hostgrid:error:password_reuse"

    stale_b = await api_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok_b}"})
    assert stale_b.status_code == 401

    valid_c = await api_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok_c}"})
    assert valid_c.status_code == 200

    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    worm = await api_client.get(
        "/api/v1/audit/verify", headers={"Authorization": f"Bearer {admin_tok}"}
    )
    assert worm.status_code == 200
    assert worm.json()["valid"] is True


async def test_admin_reset_password_and_role_change_revoke_tokens(
    api_client: httpx.AsyncClient,
    db_session: object,
) -> None:
    """Admin password reset and role update both increment token_version and revoke old JWTs."""
    del db_session
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    op_tok = await login_as(api_client, "operator_u", "OperPass!123")
    view_tok = await login_as(api_client, "viewer_u", "ViewPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    me_view = await api_client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {view_tok}"}
    )
    assert me_view.status_code == 200
    viewer_id = str(me_view.json()["id"])

    # Non-admin cannot reset passwords (403)
    denied = await api_client.post(
        f"/api/v1/users/{viewer_id}/reset-password",
        headers={"Authorization": f"Bearer {op_tok}"},
        json={"new_password": "fake-ResetByOp!123"},
    )
    assert denied.status_code == 403

    # Unknown user -> 404
    missing = await api_client.post(
        f"/api/v1/users/{uuid4()}/reset-password",
        headers=admin_hdr,
        json={"new_password": "fake-ResetUnknown!1"},
    )
    assert missing.status_code == 404

    # Lock viewer_u via failed logins, then verify admin reset clears lockout + revokes view_tok
    for _ in range(3):
        await api_client.post(
            "/api/v1/auth/login",
            json={"username": "viewer_u", "password": "fake-WrongLogin!1"},
        )
    locked = await api_client.post(
        "/api/v1/auth/login",
        json={"username": "viewer_u", "password": "ViewPass!123"},
    )
    assert locked.status_code == 423

    reset_pw = f"fake-AdminReset-{secrets.token_hex(6)}"
    reset_resp = await api_client.post(
        f"/api/v1/users/{viewer_id}/reset-password",
        headers=admin_hdr,
        json={"new_password": reset_pw},
    )
    assert reset_resp.status_code == 200

    stale_view = await api_client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {view_tok}"}
    )
    assert stale_view.status_code == 401

    fresh_view_tok = await login_as(api_client, "viewer_u", reset_pw)

    # Role change via PATCH /users/{id} also revokes fresh_view_tok
    patch_resp = await api_client.patch(
        f"/api/v1/users/{viewer_id}",
        headers=admin_hdr,
        json={"role": "approver"},
    )
    assert patch_resp.status_code == 200
    stale_after_role = await api_client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {fresh_view_tok}"}
    )
    assert stale_after_role.status_code == 401


async def test_agent_credential_rotation_and_revocation_lifecycle(
    api_client: httpx.AsyncClient,
) -> None:
    """Verify agent self-rotation, operator revocation, cross-host protection, and re-enroll."""
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    op_tok = await login_as(api_client, "operator_u", "OperPass!123")
    view_tok = await login_as(api_client, "viewer_u", "ViewPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    op_hdr = {"Authorization": f"Bearer {op_tok}"}

    host_a, cred_a1 = await _enroll_test_host(api_client, admin_hdr, hostname="rot-srv-01")
    host_b, cred_b = await _enroll_test_host(api_client, admin_hdr, hostname="rot-srv-02")

    # Cross-host rotation rejected with 403
    cross_rot = await api_client.post(
        f"/api/v1/agents/{host_a}/rotate-credential",
        headers={"Authorization": f"Bearer {cred_b}"},
    )
    assert cross_rot.status_code == 403

    # Self-rotation succeeds, invalidates cred_a1, and activates cred_a2
    rot_resp = await api_client.post(
        f"/api/v1/agents/{host_a}/rotate-credential",
        headers={"Authorization": f"Bearer {cred_a1}"},
    )
    assert rot_resp.status_code == 200
    cred_a2 = str(rot_resp.json()["agent_credential"])
    assert cred_a2 != cred_a1

    old_hb = await api_client.post(
        f"/api/v1/agents/{host_a}/heartbeat",
        headers={"Authorization": f"Bearer {cred_a1}"},
        json={"agent_version": "0.1.0", "uptime_sec": 100},
    )
    assert old_hb.status_code == 401

    new_hb = await api_client.post(
        f"/api/v1/agents/{host_a}/heartbeat",
        headers={"Authorization": f"Bearer {cred_a2}"},
        json={"agent_version": "0.1.0", "uptime_sec": 105},
    )
    assert new_hb.status_code == 200

    # Viewer cannot revoke host credential (403); unknown host -> 404
    view_rev = await api_client.post(
        f"/api/v1/hosts/{host_a}/revoke-credential",
        headers={"Authorization": f"Bearer {view_tok}"},
        json={"rationale": "Viewer should be denied"},
    )
    assert view_rev.status_code == 403

    missing_rev = await api_client.post(
        f"/api/v1/hosts/{uuid4()}/revoke-credential",
        headers=op_hdr,
        json={"rationale": "Missing host"},
    )
    assert missing_rev.status_code == 404

    # Operator revokes host_a credential -> has_active_credential=False and cred_a2 rejected
    rev_resp = await api_client.post(
        f"/api/v1/hosts/{host_a}/revoke-credential",
        headers=op_hdr,
        json={"rationale": "Compromised host key"},
    )
    assert rev_resp.status_code == 200
    assert rev_resp.json()["credential_revoked"] is True

    detail = await api_client.get(f"/api/v1/hosts/{host_a}", headers=op_hdr)
    assert detail.status_code == 200
    assert detail.json()["has_active_credential"] is False

    revoked_hb = await api_client.post(
        f"/api/v1/agents/{host_a}/heartbeat",
        headers={"Authorization": f"Bearer {cred_a2}"},
        json={"agent_version": "0.1.0", "uptime_sec": 120},
    )
    assert revoked_hb.status_code == 401

    # Re-enrolling same host restores active credential
    host_a_re, cred_a3 = await _enroll_test_host(api_client, admin_hdr, hostname="rot-srv-01")
    assert host_a_re == host_a
    assert cred_a3 != cred_a2
    detail_re = await api_client.get(f"/api/v1/hosts/{host_a}", headers=op_hdr)
    assert detail_re.json()["has_active_credential"] is True
    assert host_b != host_a

    worm = await api_client.get("/api/v1/audit/verify", headers=admin_hdr)
    assert worm.status_code == 200
    assert worm.json()["valid"] is True


async def test_session_check_covers_token_without_tv_or_jti(
    api_client: httpx.AsyncClient,
    app_instance: object,
) -> None:
    """Keep coverage of _ensure_token_active when optional claims are absent."""
    from fastapi import FastAPI
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.services.auth_service import _ensure_token_active

    assert isinstance(app_instance, FastAPI)
    async with app_instance.state.session_factory() as session:
        assert isinstance(session, AsyncSession)
        user = (
            await session.execute(select(User).where(User.username == "viewer_u"))
        ).scalar_one()
        await _ensure_token_active(session, {}, user)
    assert api_client is not None
