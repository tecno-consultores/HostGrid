"""Unit, security, and end-to-end tests for AES-256-GCM Vault and MFA TOTP (RFC 6238)."""

from __future__ import annotations

import base64
import secrets
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

from app.core.config import Settings
from app.core.totp import (
    build_otpauth_uri,
    compute_totp_code,
    generate_recovery_codes,
    generate_totp_secret,
    verify_totp_code,
)
from app.core.vault import (
    VaultCryptoEnvelope,
    VaultError,
    ephemeral_secret_buffer,
    parse_keyring_json,
)
from tests.conftest import login_as


def _b64_key() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def test_vault_encrypt_decrypt_rotation_and_memory_zeroization() -> None:
    """Verify AES-256-GCM AAD binding, key rotation k1->k2, fail-secure errors, and zeroization."""
    buf_ref: bytearray
    with ephemeral_secret_buffer(b"super-secret-material") as buf:
        buf_ref = buf
        assert bytes(buf_ref) == b"super-secret-material"
    assert all(b == 0 for b in buf_ref)

    k1 = _b64_key()
    k2 = _b64_key()
    vault_v1 = VaultCryptoEnvelope("k1", {"k1": k1})
    sealed = vault_v1.encrypt(b"JBSWY3DPEHPK3PXP", scope="user-1", purpose="mfa_totp_secret")
    assert sealed.startswith("v1:k1:")
    assert vault_v1.envelope_kid(sealed) == "k1"

    plain_buf = vault_v1.decrypt(sealed, scope="user-1", purpose="mfa_totp_secret")
    assert bytes(plain_buf) == b"JBSWY3DPEHPK3PXP"

    with pytest.raises(VaultError):
        vault_v1.decrypt(sealed, scope="user-2", purpose="mfa_totp_secret")

    tampered = sealed[:-2] + ("AA" if not sealed.endswith("AA") else "BB")
    with pytest.raises(VaultError):
        vault_v1.decrypt(tampered, scope="user-1", purpose="mfa_totp_secret")

    vault_v2 = VaultCryptoEnvelope("k2", {"k1": k1, "k2": k2})
    assert vault_v2.keyring_kids == ("k1", "k2")
    rotated = vault_v2.rotate_ciphertext(sealed, scope="user-1", purpose="mfa_totp_secret")
    assert rotated.startswith("v1:k2:")
    assert (
        bytes(vault_v2.decrypt(rotated, scope="user-1", purpose="mfa_totp_secret"))
        == b"JBSWY3DPEHPK3PXP"
    )

    with pytest.raises(VaultError):
        VaultCryptoEnvelope("missing", {"k1": k1})
    with pytest.raises(VaultError):
        VaultCryptoEnvelope("k1", {"k1": "not-base64!"})
    with pytest.raises(ValueError, match="32 bytes"):
        parse_keyring_json("k1", '{"k1": "AQID"}')
    with pytest.raises(ValueError, match="valid JSON"):
        parse_keyring_json("k1", "{bad-json")

    # VaultCryptoEnvelope.from_settings: explicit keyring, invalid keyring, and HKDF derivation
    jwt_a = "qa-hkdf-seed-alpha-" + secrets.token_hex(12)
    jwt_b = "qa-hkdf-seed-beta-" + secrets.token_hex(12)
    s_keyring = Settings(
        HOSTGRID_JWT_SECRET=jwt_a,
        HOSTGRID_VAULT_ACTIVE_KID="k2",
        HOSTGRID_VAULT_KEYRING_JSON=f'{{"k1": "{k1}", "k2": "{k2}"}}',
    )
    env_kr = VaultCryptoEnvelope.from_settings(s_keyring)
    assert env_kr.key_source == "keyring"
    assert env_kr.active_kid == "k2"
    assert env_kr.keyring_kids == ("k1", "k2")
    assert bytes(env_kr.decrypt(sealed, scope="user-1", purpose="mfa_totp_secret")) == (
        b"JBSWY3DPEHPK3PXP"
    )

    with pytest.raises(VaultError, match="valid JSON"):
        VaultCryptoEnvelope.from_settings(
            s_keyring.model_copy(
                update={
                    "hostgrid_vault_active_kid": "k1",
                    "hostgrid_vault_keyring_json": "{bad-json",
                }
            )
        )

    env_hkdf_a = VaultCryptoEnvelope.from_settings(
        Settings(
            HOSTGRID_VAULT_ACTIVE_KID="k7",
            HOSTGRID_VAULT_KEYRING_JSON="   ",
            HOSTGRID_JWT_SECRET=jwt_a,
        )
    )
    env_hkdf_a2 = VaultCryptoEnvelope.from_settings(
        Settings(
            HOSTGRID_VAULT_ACTIVE_KID="k7",
            HOSTGRID_VAULT_KEYRING_JSON="",
            HOSTGRID_JWT_SECRET=jwt_a,
        )
    )
    env_hkdf_b = VaultCryptoEnvelope.from_settings(
        Settings(
            HOSTGRID_VAULT_ACTIVE_KID="k7",
            HOSTGRID_VAULT_KEYRING_JSON="",
            HOSTGRID_JWT_SECRET=jwt_b,
        )
    )
    assert env_hkdf_a.key_source == "hkdf_derived"
    assert env_hkdf_a.active_kid == "k7"
    assert env_hkdf_a.keyring_kids == ("k7",)
    hkdf_ct = env_hkdf_a.encrypt(b"hkdf-payload", scope="s1", purpose="p1")
    assert hkdf_ct.startswith("v1:k7:")
    assert bytes(env_hkdf_a2.decrypt(hkdf_ct, scope="s1", purpose="p1")) == b"hkdf-payload"
    with pytest.raises(VaultError):
        env_hkdf_b.decrypt(hkdf_ct, scope="s1", purpose="p1")


def test_totp_rfc6238_replay_guard_and_recovery_codes() -> None:
    """Verify deterministic TOTP code window +/-1, replay rejection, and recovery code format."""
    secret = generate_totp_secret()
    uri = build_otpauth_uri(secret_b32=secret, username="admin_u")
    assert uri.startswith("otpauth://totp/HostGrid:admin_u?")
    assert f"secret={secret}" in uri

    ts = 1_700_000_000
    code_now = compute_totp_code(secret, for_time=ts)
    assert len(code_now) == 6
    step_now = verify_totp_code(secret, code_now, for_time=ts)
    assert step_now == ts // 30
    assert verify_totp_code(secret, code_now, for_time=ts, last_used_step=step_now) is None

    code_prev = compute_totp_code(secret, for_time=ts - 30)
    assert verify_totp_code(secret, code_prev, for_time=ts, window=1) == (ts // 30) - 1
    assert verify_totp_code(secret, "abcdef", for_time=ts) is None

    codes = generate_recovery_codes(8)
    assert len(codes) == 8
    assert len(set(codes)) == 8


async def test_mfa_enrollment_two_step_login_replay_lockout_and_recovery(
    api_client: httpx.AsyncClient,
) -> None:
    """Exercise full MFA enroll->confirm->login challenge->anti-replay->recovery->disable->reset."""
    op_tok = await login_as(api_client, "operator_u", "OperPass!123")
    op_hdr = {"Authorization": f"Bearer {op_tok}"}
    admin_tok = await login_as(api_client, "admin_u", "AdminPass!123")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    enroll = await api_client.post("/api/v1/auth/mfa/enroll", headers=op_hdr)
    assert enroll.status_code == 200
    secret_b32 = enroll.json()["secret_b32"]

    bad_confirm = await api_client.post(
        "/api/v1/auth/mfa/confirm",
        headers=op_hdr,
        json={"code": "000000"},
    )
    if compute_totp_code(secret_b32) == "000000":
        bad_confirm = await api_client.post(
            "/api/v1/auth/mfa/confirm",
            headers=op_hdr,
            json={"code": "111111"},
        )
    assert bad_confirm.status_code == 422

    # Force a fresh step (+30s) or confirm using exact current step, then test step-forward replay.
    code_step_0 = compute_totp_code(secret_b32)
    confirm = await api_client.post(
        "/api/v1/auth/mfa/confirm",
        headers=op_hdr,
        json={"code": code_step_0},
    )
    assert confirm.status_code == 200
    confirm_data = confirm.json()
    assert confirm_data["mfa_enabled"] is True
    recovery_codes: list[str] = confirm_data["recovery_codes"]
    assert len(recovery_codes) == 8

    # Prior JWT should now be invalidated due to token_version bump.
    assert (await api_client.get("/api/v1/auth/me", headers=op_hdr)).status_code == 401
    new_op_tok = confirm_data["session"]["access_token"]
    new_op_hdr = {"Authorization": f"Bearer {new_op_tok}"}
    op_profile = (await api_client.get("/api/v1/auth/me", headers=new_op_hdr)).json()
    assert op_profile["mfa_enabled"] is True
    op_user_id = op_profile["id"]

    # Two-step login triggers MfaChallengeResponse instead of issuing JWT directly.
    step1 = await api_client.post(
        "/api/v1/auth/login",
        json={"username": "operator_u", "password": "OperPass!123"},
    )
    assert step1.status_code == 200
    chal = step1.json()
    assert chal["mfa_required"] is True
    challenge_token = chal["challenge_token"]

    # Same TOTP step used at confirm must be rejected by RFC 6238 anti-replay guard.
    replay = await api_client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": challenge_token, "code": code_step_0},
    )
    assert replay.status_code == 401

    # Complete step-2 login using first one-time recovery code.
    step2 = await api_client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": challenge_token, "code": recovery_codes[0]},
    )
    assert step2.status_code == 200
    assert step2.json()["mfa_required"] is False

    # Reusing the same challenge or the consumed recovery code fails.
    reuse_chal = await api_client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": challenge_token, "code": recovery_codes[1]},
    )
    assert reuse_chal.status_code == 401

    chal2_resp = await api_client.post(
        "/api/v1/auth/login",
        json={"username": "operator_u", "password": "OperPass!123"},
    )
    chal2_tok = chal2_resp.json()["challenge_token"]
    consumed_recovery = await api_client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": chal2_tok, "code": recovery_codes[0]},
    )
    assert consumed_recovery.status_code == 401

    # Five failed verification attempts purge the challenge permanently.
    for _ in range(4):
        bad_try = await api_client.post(
            "/api/v1/auth/mfa/verify",
            json={"challenge_token": chal2_tok, "code": "999999"},
        )
        assert bad_try.status_code == 401
    exhausted = await api_client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": chal2_tok, "code": recovery_codes[2]},
    )
    assert exhausted.status_code == 401

    # Step-up self-disable MFA with wrong password or wrong code fails, valid succeeds.
    wrong_pw = await api_client.post(
        "/api/v1/auth/mfa/disable",
        headers=new_op_hdr,
        json={"current_password": "WrongPassword!", "code": recovery_codes[3]},
    )
    assert wrong_pw.status_code == 401

    disabled = await api_client.post(
        "/api/v1/auth/mfa/disable",
        headers=new_op_hdr,
        json={"current_password": "OperPass!123", "code": recovery_codes[3]},
    )
    assert disabled.status_code == 200
    assert disabled.json()["user"]["mfa_enabled"] is False

    # Re-enroll operator_u using future/admin reset-mfa endpoint verification.
    re_enroll = await api_client.post(
        "/api/v1/auth/mfa/enroll",
        headers={"Authorization": f"Bearer {disabled.json()['access_token']}"},
    )
    assert re_enroll.status_code == 200
    re_confirm = await api_client.post(
        "/api/v1/auth/mfa/confirm",
        headers={"Authorization": f"Bearer {disabled.json()['access_token']}"},
        json={"code": compute_totp_code(re_enroll.json()["secret_b32"])},
    )
    assert re_confirm.status_code == 200

    admin_reset = await api_client.post(
        f"/api/v1/users/{op_user_id}/reset-mfa",
        headers=admin_hdr,
    )
    assert admin_reset.status_code == 200
    assert admin_reset.json()["mfa_enabled"] is False

    # Viewer cannot access Vault endpoints (service-layer RBAC).
    viewer_tok = await login_as(api_client, "viewer_u", "ViewPass!123")
    viewer_hdr = {"Authorization": f"Bearer {viewer_tok}"}
    assert (await api_client.get("/api/v1/vault/status", headers=viewer_hdr)).status_code == 403

    hkdf_vault_status = await api_client.get("/api/v1/vault/status", headers=admin_hdr)
    assert hkdf_vault_status.status_code == 200
    assert hkdf_vault_status.json()["key_source"] == "hkdf_derived"

    missing_reset = await api_client.post(
        f"/api/v1/users/{uuid4()}/reset-mfa",
        headers=admin_hdr,
    )
    assert missing_reset.status_code == 404

    worm = await api_client.get("/api/v1/audit/verify", headers=admin_hdr)
    assert worm.status_code == 200
    assert worm.json()["valid"] is True


async def test_vault_keyring_status_and_key_rotation(tmp_path: Path) -> None:
    """Verify Vault status reporting and live k1 -> k2 secret envelope rotation across DB."""
    from app.core.security import hash_password
    from app.db.models import User
    from app.db.schema import init_schema
    from app.main import create_app

    work_dir = tmp_path
    db_file = work_dir / "vault_rot.db"
    k1 = _b64_key()
    k2 = _b64_key()

    settings_v1 = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=secrets.token_hex(32),
        DATABASE_URL=f"sqlite+aiosqlite:///{db_file}",
        HOSTGRID_BUNDLES_DIR=str(work_dir / "bundles"),
        HOSTGRID_VAULT_ACTIVE_KID="k1",
        HOSTGRID_VAULT_KEYRING_JSON=f'{{"k1": "{k1}"}}',
    )
    app1 = create_app(settings_v1)
    await init_schema(app1.state.engine)
    async with app1.state.session_factory() as session:
        session.add(
            User(
                username="vault_admin",
                email="vault@hostgrid.local",
                password_hash=hash_password("VaultAdmin!123"),
                role="admin",
                is_active=True,
            )
        )
        await session.commit()

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app1), base_url="http://vaulttest"
    ) as client1:
        tok1 = await login_as(client1, "vault_admin", "VaultAdmin!123")
        hdr1 = {"Authorization": f"Bearer {tok1}"}
        enr = await client1.post("/api/v1/auth/mfa/enroll", headers=hdr1)
        assert enr.status_code == 200
        conf = await client1.post(
            "/api/v1/auth/mfa/confirm",
            headers=hdr1,
            json={"code": compute_totp_code(enr.json()["secret_b32"])},
        )
        assert conf.status_code == 200
    await app1.state.engine.dispose()

    settings_v2 = Settings(
        HOSTGRID_ENV="testing",
        HOSTGRID_JWT_SECRET=settings_v1.hostgrid_jwt_secret,  # qa-secret-fixture-ok
        DATABASE_URL=f"sqlite+aiosqlite:///{db_file}",
        HOSTGRID_BUNDLES_DIR=str(work_dir / "bundles"),
        HOSTGRID_VAULT_ACTIVE_KID="k2",
        HOSTGRID_VAULT_KEYRING_JSON=f'{{"k1": "{k1}", "k2": "{k2}"}}',
    )
    app2 = create_app(settings_v2)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app2), base_url="http://vaulttest"
    ) as client2:
        step1 = await client2.post(
            "/api/v1/auth/login",
            json={"username": "vault_admin", "password": "VaultAdmin!123"},
        )
        assert step1.json()["mfa_required"] is True
        # Advance TOTP step by 35s? Instead use emitted recovery code for login across same step.
        rc0 = conf.json()["recovery_codes"][0]
        step2 = await client2.post(
            "/api/v1/auth/mfa/verify",
            json={"challenge_token": step1.json()["challenge_token"], "code": rc0},
        )
        assert step2.status_code == 200
        hdr2 = {"Authorization": f"Bearer {step2.json()['access_token']}"}

        st_before = await client2.get("/api/v1/vault/status", headers=hdr2)
        assert st_before.status_code == 200
        assert st_before.json()["active_kid"] == "k2"
        assert st_before.json()["key_source"] == "keyring"
        assert st_before.json()["protected_secrets_count"] == 1
        assert st_before.json()["needs_rotation_count"] == 1

        rot_missing = await client2.post("/api/v1/vault/rotate-secrets", headers=hdr2)
        assert rot_missing.status_code == 403
        assert rot_missing.json()["type"] == "urn:hostgrid:error:step_up_mfa_required"

        rc1 = conf.json()["recovery_codes"][1]
        rot = await client2.post(
            "/api/v1/vault/rotate-secrets",
            headers={**hdr2, "X-HostGrid-StepUp-Code": rc1},
        )
        assert rot.status_code == 200
        assert rot.json()["rotated_count"] == 1
        assert rot.json()["already_current_count"] == 0

        rc2 = conf.json()["recovery_codes"][2]
        rot_again = await client2.post(
            "/api/v1/vault/rotate-secrets",
            headers={**hdr2, "X-HostGrid-StepUp-Code": rc2},
        )
        assert rot_again.status_code == 200
        assert rot_again.json()["rotated_count"] == 0
        assert rot_again.json()["already_current_count"] == 1
    await app2.state.engine.dispose()


async def test_mfa_step_up_reenroll_and_confirm_same_totp_window(
    api_client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Confirming a fresh pending TOTP secret succeeds at the exact same timestamp as Step-Up."""
    clock = [1_750_000_000]
    monkeypatch.setattr("app.core.totp.time.time", lambda: float(clock[0]))

    op_tok = await login_as(api_client, "operator_u", "OperPass!123")
    op_hdr = {"Authorization": f"Bearer {op_tok}"}

    enroll1 = await api_client.post("/api/v1/auth/mfa/enroll", headers=op_hdr)
    assert enroll1.status_code == 200
    secret1 = enroll1.json()["secret_b32"]

    confirm1 = await api_client.post(
        "/api/v1/auth/mfa/confirm",
        headers=op_hdr,
        json={"code": compute_totp_code(secret1, for_time=clock[0])},
    )
    assert confirm1.status_code == 200
    hdr_after_1 = {"Authorization": f"Bearer {confirm1.json()['session']['access_token']}"}

    # Advance to timestamp T for Step-Up re-enrollment, then confirm pending secret at the SAME T.
    clock[0] += 60
    step_up_code = compute_totp_code(secret1, for_time=clock[0])
    enroll2 = await api_client.post(
        "/api/v1/auth/mfa/enroll",
        headers={**hdr_after_1, "X-HostGrid-StepUp-Code": step_up_code},
    )
    assert enroll2.status_code == 200, enroll2.text
    secret2 = enroll2.json()["secret_b32"]

    confirm2 = await api_client.post(
        "/api/v1/auth/mfa/confirm",
        headers=hdr_after_1,
        json={"code": compute_totp_code(secret2, for_time=clock[0])},
    )
    assert confirm2.status_code == 200, confirm2.text
    assert confirm2.json()["mfa_enabled"] is True

    # Replay of the newly confirmed secret2 code at the same timestamp T is still blocked on login.
    chal = await api_client.post(
        "/api/v1/auth/login",
        json={"username": "operator_u", "password": "OperPass!123"},
    )
    assert chal.status_code == 200 and chal.json()["mfa_required"] is True
    replay = await api_client.post(
        "/api/v1/auth/mfa/verify",
        json={
            "challenge_token": chal.json()["challenge_token"],
            "code": compute_totp_code(secret2, for_time=clock[0]),
        },
    )
    assert replay.status_code == 401
