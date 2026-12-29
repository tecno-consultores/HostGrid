// SPDX-License-Identifier: GPL-3.0-only

import { expect, test } from "@playwright/test";
import { apiAdminToken, ensureUser, generateTotp, loginViaUi } from "./helpers";

test.describe("Auth, Native <dialog> MFA, Recovery Codes, and STIG V6R5 Lockout", () => {
  test("executes 1-step login, native showModal MFA with offline QR, Escape dismiss, 19-char recovery login, regen/disable MFA, and 3-attempt 423 lockout", async ({
    page,
    request,
  }) => {
    const adminJwt = await apiAdminToken(request);
    const mfaUser = `e2e_mfa_${Date.now()}`;
    const mfaPass = "StigValidPass2026!@#";
    const lockUser = `e2e_lock_${Date.now()}`;
    const lockPass = "StigLockPass2026!@#";

    await ensureUser(request, adminJwt, {
      username: mfaUser,
      email: `${mfaUser}@hostgrid.internal`,
      password: mfaPass,
      role: "operator",
    });
    await ensureUser(request, adminJwt, {
      username: lockUser,
      email: `${lockUser}@hostgrid.internal`,
      password: lockPass,
      role: "viewer",
    });

    // 1. 1-step login
    await loginViaUi(page, mfaUser, mfaPass);
    await expect(page.getByRole("heading", { name: "Vista de Flota" })).toBeVisible();

    // 2. Open MFA modal -> verify native <dialog open> via showModal() + explicit secret generation + Escape dismissal
    await page.getByRole("button", { name: "Activar MFA" }).click();
    const mfaDialog = page.locator('dialog[aria-labelledby="mfa-dialog-title"]');
    await expect(mfaDialog).toHaveAttribute("open", "");
    const isModalOpen = await mfaDialog.evaluate((el) => (el as HTMLDialogElement).open === true);
    expect(isModalOpen).toBe(true);

    // Must require explicit click before generating TOTP secret
    await expect(mfaDialog.getByRole("button", { name: /Generar secreto TOTP/i })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(mfaDialog).not.toHaveAttribute("open", "");

    // 3. Re-open, generate secret, verify offline QR SVG renders with real dimensions, confirm TOTP
    await page.getByRole("button", { name: "Activar MFA" }).click();
    await mfaDialog.getByRole("button", { name: /Generar secreto TOTP/i }).click();

    const secretEl = mfaDialog.locator("p.text-sky-300").first();
    await expect(secretEl).toBeVisible();
    const secretB32 = (await secretEl.textContent())?.trim() ?? "";
    expect(secretB32.length).toBeGreaterThanOrEqual(16);

    const qrSvg = mfaDialog.locator("svg[role='img']");
    await expect(qrSvg).toBeVisible();
    const qrBox = await qrSvg.boundingBox();
    expect(qrBox).not.toBeNull();
    expect((qrBox?.width ?? 0) > 0 && (qrBox?.height ?? 0) > 0).toBe(true);

    await mfaDialog.locator("#mfa-enroll-otp").fill(generateTotp(secretB32));
    await mfaDialog.getByRole("button", { name: /Confirmar y activar MFA/i }).click();

    // Capture two 19-char recovery codes (XXXX-XXXX-XXXX-XXXX) to avoid same-window TOTP replay
    const codeItems = mfaDialog.locator("ul li");
    await expect(codeItems.first()).toBeVisible();
    const recoveryCode1 = ((await codeItems.nth(0).textContent()) ?? "").trim();
    const recoveryCode2 = ((await codeItems.nth(1).textContent()) ?? "").trim();
    expect(recoveryCode1).toMatch(/^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/);
    expect(recoveryCode1.length).toBe(19);
    expect(recoveryCode2.length).toBe(19);

    await mfaDialog.getByRole("button", { name: /^Cerrar$/i }).click();
    await expect(page.getByRole("button", { name: "MFA ON" })).toBeVisible();

    // 4. Logout and sign in using the 19-char recovery code
    await page.getByRole("button", { name: "Cerrar sesión" }).click();
    await loginViaUi(page, mfaUser, mfaPass);
    await expect(page.getByText(/Verificación MFA TOTP requerida/i)).toBeVisible();
    await page.getByRole("button", { name: /Usar código de recuperación/i }).click();
    await page.getByLabel(/Código de recuperación/i).fill(recoveryCode1);
    await page.getByRole("button", { name: /Verificar código MFA/i }).click();
    await expect(page.getByRole("heading", { name: "Vista de Flota" })).toBeVisible();

    // 5. Regenerate recovery codes (using recoveryCode2) & disable MFA using a fresh code
    await page.getByRole("button", { name: "MFA ON" }).click();
    await mfaDialog.locator("#mfa-regen-code").fill(recoveryCode2);
    await mfaDialog.getByRole("button", { name: /Regenerar códigos de recuperación/i }).click();
    await expect(mfaDialog.locator("ul li").first()).toBeVisible();
    const freshRecoveryCode = ((await mfaDialog.locator("ul li").first().textContent()) ?? "").trim();
    expect(freshRecoveryCode.length).toBe(19);

    // Close and re-open dialog to clear newly generated recovery codes list and reveal disable form
    await mfaDialog.getByRole("button", { name: /^Cerrar$/i }).click();
    await page.getByRole("button", { name: "MFA ON" }).click();

    await mfaDialog.locator("#mfa-disable-pw").fill(mfaPass);
    await mfaDialog.locator("#mfa-disable-code").fill(freshRecoveryCode);
    await mfaDialog.getByRole("button", { name: /Desactivar MFA/i }).click();
    await expect(mfaDialog.getByText(/MFA TOTP desactivado/i)).toBeVisible();
    await mfaDialog.getByRole("button", { name: /^Cerrar$/i }).click();
    await expect(page.getByRole("button", { name: "Activar MFA" })).toBeVisible();

    // 6. STIG V6R5 lockout: 3 failed attempts lock the account (401x3), then 4th attempt (even with valid password) returns 423 Locked
    await page.getByRole("button", { name: "Cerrar sesión" }).click();
    const statuses: number[] = [];
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const respPromise = page.waitForResponse((r) => r.url().includes("/api/v1/auth/login"));
      await page.getByLabel("Usuario").fill(lockUser);
      await page
        .getByLabel("Contraseña")
        .fill(attempt < 3 ? "WrongPassword15Chars!!" : lockPass);
      await page.getByRole("button", { name: "Iniciar sesión" }).click();
      const resp = await respPromise;
      statuses.push(resp.status());
      await expect(page.getByRole("alert")).toBeVisible();
    }
    expect(statuses).toEqual([401, 401, 401, 423]);
  });

  test("REQ-007: purges localStorage/sessionStorage on logout and enforces 10-minute privileged idle timeout via page.clock", async ({
    page,
    request,
  }) => {
    const adminJwt = await apiAdminToken(request);
    const idleAdmin = `e2e_idle_adm_${Date.now()}`;
    const idlePass = "StigIdleAdmin2026!@#";

    await ensureUser(request, adminJwt, {
      username: idleAdmin,
      email: `${idleAdmin}@hostgrid.internal`,
      password: idlePass,
      role: "admin",
    });

    await page.clock.install();

    // 1. Verify explicit logout awaits server revocation and purges localStorage & sessionStorage
    await loginViaUi(page, idleAdmin, idlePass);
    await expect(page.getByRole("heading", { name: "Vista de Flota" })).toBeVisible();

    await page.evaluate(() => {
      window.localStorage.setItem("hg_e2e_sensitive", "must-be-purged");
      window.sessionStorage.setItem("hg_e2e_draft", "must-be-purged");
    });

    const logoutRespPromise = page.waitForResponse(
      (r) => r.url().includes("/api/v1/auth/logout") && r.request().method() === "POST"
    );
    await page.getByRole("button", { name: "Cerrar sesión" }).click();
    const logoutResp = await logoutRespPromise;
    expect(logoutResp.status()).toBe(200);
    await expect(page.getByRole("button", { name: "Iniciar sesión" })).toBeVisible();

    const afterManualLogout = await page.evaluate(() => ({
      localLen: window.localStorage.length,
      sessionLen: window.sessionStorage.length,
    }));
    expect(afterManualLogout).toEqual({ localLen: 0, sessionLen: 0 });

    // 2. Verify privileged admin session enforces strict 10-minute idle timeout via page.clock
    await loginViaUi(page, idleAdmin, idlePass);
    await expect(page.getByRole("heading", { name: "Vista de Flota" })).toBeVisible();

    await page.evaluate(() => {
      window.localStorage.setItem("hg_idle_probe", "purge-on-idle");
    });

    // At 9 minutes idle (< 10m privileged limit), session must still be active
    await page.clock.fastForward(9 * 60 * 1000);
    await expect(page.getByRole("heading", { name: "Vista de Flota" })).toBeVisible();

    // Advance 90s past 10-minute threshold -> automatic STIG idle logout & storage purge
    await page.clock.fastForward(90_000);
    await expect(page.getByRole("button", { name: "Iniciar sesión" })).toBeVisible();
    await expect(page.getByRole("alert")).toContainText(/10 minutos de inactividad/i);

    const afterIdleLogout = await page.evaluate(() => ({
      localLen: window.localStorage.length,
      sessionLen: window.sessionStorage.length,
    }));
    expect(afterIdleLogout).toEqual({ localLen: 0, sessionLen: 0 });
  });
});
