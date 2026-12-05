// SPDX-License-Identifier: GPL-3.0-only

import crypto from "node:crypto";
import { expect, test } from "@playwright/test";
import { API_URL, apiAdminToken, ensureUser, generateTotp, loginViaUi } from "./helpers";

test.describe("Multi-Role Governance Patching, 19-Char Recovery Step-Up MFA, Detail/Cancel & WORM", () => {
  test("completes operator create/dry-run/detail/cancel + approver 19-char Step-Up MFA approval + WORM OK", async ({
    page,
    request,
  }) => {
    const adminJwt = await apiAdminToken(request);
    const suffix = String(Date.now()).slice(-6);
    const opUser = `e2e_op_${suffix}`;
    const appUser = `e2e_app_${suffix}`;
    const sharedPass = "GovMakerChecker2026!@#";

    await ensureUser(request, adminJwt, {
      username: opUser,
      email: `${opUser}@hostgrid.internal`,
      password: sharedPass,
      role: "operator",
    });
    await ensureUser(request, adminJwt, {
      username: appUser,
      email: `${appUser}@hostgrid.internal`,
      password: sharedPass,
      role: "approver",
    });

    // Enable MFA for approver via internal API setup so we have a guaranteed 19-char recovery code for Step-Up
    const appLogin = await request.post(`${API_URL}/api/v1/auth/login`, {
      data: { username: appUser, password: sharedPass },
    });
    expect(appLogin.status()).toBe(200);
    const appJwt = ((await appLogin.json()) as { access_token: string }).access_token;
    const enrollRes = await request.post(`${API_URL}/api/v1/auth/mfa/enroll`, {
      headers: { Authorization: `Bearer ${appJwt}` },
    });
    const { secret_b32 } = (await enrollRes.json()) as { secret_b32: string };
    const confirmRes = await request.post(`${API_URL}/api/v1/auth/mfa/confirm`, {
      headers: { Authorization: `Bearer ${appJwt}` },
      data: { code: generateTotp(secret_b32) },
    });
    expect(confirmRes.status()).toBe(200);
    const { recovery_codes } = (await confirmRes.json()) as { recovery_codes: string[] };
    const loginRecovery = recovery_codes[0]!;
    const stepUpRecovery = recovery_codes[1]!;
    expect(stepUpRecovery.length).toBe(19);

    // Seed an eligible host with repo_access_ok=true and gpg_verified=true via agent enrollment + snapshot
    const tokRes = await request.post("/api/v1/enrollments/tokens", {
      headers: { Authorization: `Bearer ${adminJwt}` },
      data: { label: `gov-host-${suffix}`, environment: "prod", ttl_minutes: 30 },
    });
    const { enrollment_token } = (await tokRes.json()) as { enrollment_token: string };
    const govHostname = `srv-gov-${suffix}`;
    const regRes = await request.post("/api/v1/enrollments/register", {
      data: {
        enrollment_token,
        hostname: govHostname,
        machine_id_hash: crypto.createHash("sha256").update(govHostname).digest("hex"),
        os_family: "debian",
        os_name: "Debian",
        os_version: "12",
        kernel_version: "6.1.0",
        arch: "amd64",
        init_system: "systemd",
        connectivity_mode: "lan",
        environment: "prod",
      },
    });
    const { host_id, agent_credential } = (await regRes.json()) as {
      host_id: string;
      agent_credential: string;
    };
    const snapRes = await request.post("/api/v1/snapshots", {
      headers: { Authorization: `Bearer ${agent_credential}` },
      data: {
        host_id,
        collected_at: "2026-12-04T12:00:00.000Z",
        agent_version: "0.2.0",
        connectivity_mode: "lan",
        probe: {
          os_family: "debian",
          os_name: "Debian",
          os_version: "12",
          kernel_version: "6.1.0",
          arch: "amd64",
          init_system: "systemd",
          capabilities: {},
        },
        packages: [
          {
            package_manager: "dpkg",
            name: "openssl",
            source_package: "openssl",
            epoch: "",
            version: "3.0.11",
            release: "",
            arch: "amd64",
          },
        ],
        network: { listening_sockets: [] },
        services: [],
        sysctl: {},
        repos: { access_ok: true, gpg_verified: true, configured_sources: ["deb https://mirror/debian bookworm main"] },
        lynis: { executed: false },
      },
    });
    expect(snapRes.status()).toBe(201);

    // 1. Operator logs in, creates Plan A (approve) and Plan B (cancel)
    await loginViaUi(page, opUser, sharedPass);
    await page.getByRole("link", { name: "Gobernanza" }).click();
    await expect(page.getByRole("heading", { name: /Gobernanza de Parcheo/i })).toBeVisible();

    const planATitle = `Plan Aprobacion ${suffix}`;
    const planBTitle = `Plan Cancelar ${suffix}`;

    for (const title of [planATitle, planBTitle]) {
      await page.getByLabel(/Título del plan/i).fill(title);
      await page.getByLabel(/Paquetes/i).fill("openssl");
      await page.getByLabel(/Filtrar servidores objetivo/i).fill(govHostname);
      const hostCheckbox = page.getByLabel(new RegExp(govHostname));
      await expect(hostCheckbox).toBeVisible();
      if (!(await hostCheckbox.isChecked())) {
        await hostCheckbox.check();
      }
      await page.getByRole("button", { name: /Crear Plan y Ejecutar Precheck/i }).click();
      await expect(page.getByText(new RegExp(`Plan "${title}" creado`))).toBeVisible();
    }

    // 2. Open Detail dialog on Plan A & submit Dry-Run
    const planACard = page.locator("li", { hasText: planATitle });
    await planACard.getByRole("button", { name: new RegExp(`Ver detalle de ${planATitle}`) }).click();
    const detailDialog = page.locator('dialog[aria-labelledby="plan-detail-title"]');
    await expect(detailDialog).toHaveAttribute("open", "");
    await expect(detailDialog.getByText(planATitle)).toBeVisible();
    await detailDialog.getByRole("button", { name: /^Cerrar$/i }).click();

    await planACard.getByRole("button", { name: /Registrar Dry-Run Verificado/i }).click();
    await expect(planACard.getByText("PENDING_APPROVAL")).toBeVisible();

    // 3. Cancel Plan B via UI
    const planBCard = page.locator("li", { hasText: planBTitle });
    await planBCard.getByPlaceholder(/Motivo de cancelación/i).fill("Ventana reprogramada E2E");
    await planBCard.getByRole("button", { name: /Cancelar Plan/i }).click();
    await expect(planBCard.getByText("CANCELLED")).toBeVisible();

    // 4. Switch to Approver (with MFA) and approve Plan A using 19-char recovery Step-Up MFA
    await page.getByRole("button", { name: "Cerrar sesión" }).click();
    await loginViaUi(page, appUser, sharedPass);
    await page.getByRole("button", { name: /Usar código de recuperación/i }).click();
    await page.getByLabel(/Código de recuperación/i).fill(loginRecovery);
    await page.getByRole("button", { name: /Verificar código MFA/i }).click();
    await page.getByRole("link", { name: "Gobernanza" }).click();

    const approverPlanA = page.locator("li", { hasText: planATitle });
    await expect(approverPlanA).toBeVisible();
    await approverPlanA.getByPlaceholder(/Justificación auditable para WORM/i).fill("Aprobación Maker-Checker E2E");
    await approverPlanA.getByLabel(/Código Step-Up MFA/i).fill(stepUpRecovery);
    await approverPlanA.getByRole("button", { name: /Aprobar Plan/i }).click();
    await expect(approverPlanA.getByText("APPROVED", { exact: true })).toBeVisible();

    // 5. Verify WORM SHA-256 chain integrity via header button
    await page.getByRole("button", { name: /Verificar WORM/i }).click();
    await expect(page.getByRole("button", { name: /WORM OK/i })).toBeVisible();
  });
});
