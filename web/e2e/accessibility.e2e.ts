// SPDX-License-Identifier: GPL-3.0-only

import crypto from "node:crypto";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { ADMIN_PASS, ADMIN_USER, apiAdminToken, loginViaUi } from "./helpers";

async function assertZeroWcagViolations(page: Page, contextLabel: string): Promise<void> {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(
    results.violations,
    `WCAG 2.2 AA violations on ${contextLabel}: ${JSON.stringify(results.violations, null, 2)}`
  ).toEqual([]);
}

function countHeadersByName(
  headers: ReadonlyArray<{ readonly name: string; readonly value: string }>
): ReadonlyMap<string, readonly string[]> {
  const grouped = new Map<string, string[]>();
  for (const h of headers) {
    const key = h.name.toLowerCase();
    const list = grouped.get(key) ?? [];
    list.push(h.value);
    grouped.set(key, list);
  }
  return grouped;
}

test.describe("WCAG 2.2 AA Full-Route & Modal Audit, Single-Occurrence OSHP/CSP Headers, and Coarse-Pointer Touch Targets", () => {
  test("emits single-occurrence OSHP and CSP headers on / and /api/v1/hosts without Nginx/FastAPI duplication", async ({
    request,
  }) => {
    // 1. SPA root (/) owned by Nginx static security headers
    const spaRes = await request.get("/");
    expect(spaRes.status()).toBe(200);
    const spaHeaders = countHeadersByName(spaRes.headersArray());
    for (const required of [
      "content-security-policy",
      "x-content-type-options",
      "x-frame-options",
      "referrer-policy",
      "permissions-policy",
      "cross-origin-opener-policy",
      "cross-origin-resource-policy",
    ]) {
      const vals = spaHeaders.get(required) ?? [];
      expect(vals.length, `Expected exactly 1 '${required}' header on /, got ${vals.length}`).toBe(1);
    }
    expect(spaHeaders.get("content-security-policy")?.[0]).not.toContain("unsafe-inline");
    expect(spaHeaders.get("x-content-type-options")?.[0]).toBe("nosniff");
    expect(spaHeaders.get("x-frame-options")?.[0]).toBe("DENY");

    // 2. Proxied API (/api/v1/hosts) owned by FastAPI OSHP middleware (zero duplicate CSP/OSHP from Nginx)
    const adminJwt = await apiAdminToken(request);
    const apiRes = await request.get("/api/v1/hosts", {
      headers: { Authorization: `Bearer ${adminJwt}` },
    });
    expect(apiRes.status()).toBe(200);
    const apiHeaders = countHeadersByName(apiRes.headersArray());
    for (const apiOshp of [
      "content-security-policy",
      "x-content-type-options",
      "x-frame-options",
      "referrer-policy",
      "permissions-policy",
    ]) {
      const vals = apiHeaders.get(apiOshp) ?? [];
      expect(
        vals.length,
        `Expected exactly 1 '${apiOshp}' header on /api/v1/hosts (no Nginx duplication), got ${vals.length}: ${JSON.stringify(vals)}`
      ).toBe(1);
    }
    expect(apiHeaders.get("x-content-type-options")?.[0]).toBe("nosniff");
    expect(apiHeaders.get("x-frame-options")?.[0]).toBe("DENY");
    // SPA-only COOP/CORP headers from Nginx must not leak onto proxied /api/ responses
    expect((apiHeaders.get("cross-origin-opener-policy") ?? []).length).toBe(0);
    expect((apiHeaders.get("cross-origin-resource-policy") ?? []).length).toBe(0);
  });

  test("passes @axe-core/playwright WCAG 2.2 AA (0 violations) across Login, all 7 routes, /hosts/:hostId tabs, and open <dialog> modals", async ({
    page,
    request,
  }) => {
    const adminJwt = await apiAdminToken(request);
    const suffix = String(Date.now()).slice(-6);
    const a11yHostname = `srv-a11y-${suffix}`;

    // Seed an enrolled host with a snapshot so /hosts/:hostId renders all 4 tabs with live data
    const tokRes = await request.post("/api/v1/enrollments/tokens", {
      headers: { Authorization: `Bearer ${adminJwt}` },
      data: { label: `a11y-${suffix}`, environment: "prod", ttl_minutes: 30 },
    });
    expect(tokRes.status()).toBe(201);
    const { enrollment_token } = (await tokRes.json()) as { enrollment_token: string };

    const regRes = await request.post("/api/v1/enrollments/register", {
      data: {
        enrollment_token,
        hostname: a11yHostname,
        machine_id_hash: crypto.createHash("sha256").update(a11yHostname).digest("hex"),
        os_family: "debian",
        os_name: "Debian GNU/Linux",
        os_version: "12",
        kernel_version: "6.1.0-26-amd64",
        arch: "amd64",
        init_system: "systemd",
        connectivity_mode: "lan",
        environment: "prod",
      },
    });
    expect(regRes.status()).toBe(201);
    const { host_id, agent_credential } = (await regRes.json()) as {
      host_id: string;
      agent_credential: string;
    };

    const snapRes = await request.post("/api/v1/snapshots", {
      headers: { Authorization: `Bearer ${agent_credential}` },
      data: {
        host_id,
        collected_at: "2026-12-29T12:00:00.000Z",
        agent_version: "0.3.2",
        connectivity_mode: "lan",
        probe: {
          os_family: "debian",
          os_name: "Debian GNU/Linux",
          os_version: "12",
          kernel_version: "6.1.0-26-amd64",
          arch: "amd64",
          init_system: "systemd",
          capabilities: {
            package_manager: { status: "supported", binary: "dpkg", fallback_used: false },
          },
        },
        packages: [
          {
            package_manager: "dpkg",
            name: "openssl",
            source_package: "openssl",
            epoch: "",
            version: "3.0.11-1~deb12u2",
            release: "",
            arch: "amd64",
          },
        ],
        network: { listening_sockets: [] },
        services: [{ name: "ssh.service", state: "running", init_system: "systemd" }],
        sysctl: { "net.ipv4.ip_forward": "0" },
        repos: { access_ok: true, gpg_verified: true, configured_sources: ["deb https://mirror/debian bookworm main"] },
        lynis: { executed: true, lynis_version: "3.1.4", report_dat: "lynis_version=3.1.4\nhardening_index=74\n" },
      },
    });
    expect(snapRes.status()).toBe(201);

    // 1. Login page (unauthenticated)
    await page.goto("/");
    await expect(page.getByRole("heading", { name: /HostGrid Control Plane/i })).toBeVisible();
    await assertZeroWcagViolations(page, "LoginPage");

    // 2. Authenticate and audit all 6 primary routes
    await loginViaUi(page, ADMIN_USER, ADMIN_PASS);
    await expect(page.getByRole("heading", { name: "Vista de Flota" })).toBeVisible();

    for (const route of ["/", "/cves", "/import", "/governance", "/telemetry", "/operations"]) {
      await page.goto(route);
      await page.waitForLoadState("networkidle");
      await assertZeroWcagViolations(page, `route:${route}`);
    }

    // Verify closed webhook dialogs on /operations have zero dangling aria-labelledby references
    const danglingDialogs = await page.evaluate(() => {
      return Array.from(document.querySelectorAll("dialog[aria-labelledby]"))
        .map((d) => d.getAttribute("aria-labelledby") ?? "")
        .filter((id) => id && !document.getElementById(id));
    });
    expect(danglingDialogs).toEqual([]);

    // 3. Audit 7th route (/hosts/:hostId) across all 4 tabs
    await page.goto(`/hosts/${host_id}`);
    await expect(page.getByRole("heading", { name: a11yHostname })).toBeVisible();
    await page.waitForLoadState("networkidle");
    await assertZeroWcagViolations(page, "/hosts/:hostId [overview]");

    for (const tabLabel of [
      "Hallazgos Deduplicados",
      "Drift entre Snapshots",
      "Paquetes SBOM",
    ]) {
      await page.getByRole("tab", { name: tabLabel }).click();
      await page.waitForLoadState("networkidle");
      await assertZeroWcagViolations(page, `/hosts/:hostId [${tabLabel}]`);
    }

    // 4. Audit open native <dialog> modals
    await page.getByRole("button", { name: /Revocar credencial/i }).click();
    const revokeDialog = page.locator('dialog[aria-labelledby="revoke-cred-title"]');
    await expect(revokeDialog).toHaveAttribute("open", "");
    await assertZeroWcagViolations(page, "dialog:RevokeCredential");
    await page.keyboard.press("Escape");
    await expect(revokeDialog).not.toHaveAttribute("open", "");

    await page.getByRole("button", { name: /Cambiar contraseña/i }).click();
    const pwDialog = page.locator('dialog[aria-labelledby="change-pw-title"]');
    await expect(pwDialog).toHaveAttribute("open", "");
    await assertZeroWcagViolations(page, "dialog:ChangePassword");
    await page.keyboard.press("Escape");
    await expect(pwDialog).not.toHaveAttribute("open", "");

    const mfaBtn = page.getByRole("button", { name: /Activar MFA|MFA ON/i });
    await mfaBtn.click();
    const mfaDialog = page.locator('dialog[aria-labelledby="mfa-dialog-title"]');
    await expect(mfaDialog).toHaveAttribute("open", "");
    await assertZeroWcagViolations(page, "dialog:MfaConfig");
    await page.keyboard.press("Escape");
    await expect(mfaDialog).not.toHaveAttribute("open", "");

    // Open Edit Host modal on FleetPage
    await page.goto("/");
    await page.locator("#flt-search").fill(a11yHostname);
    const editHostBtn = page.getByRole("button", { name: `Editar ${a11yHostname}` });
    await expect(editHostBtn).toBeVisible();
    await editHostBtn.click();
    const editHostDialog = page.locator('dialog[aria-labelledby="edit-host-title"]');
    await expect(editHostDialog).toHaveAttribute("open", "");
    await assertZeroWcagViolations(page, "dialog:EditHost");
    await page.keyboard.press("Escape");
    await expect(editHostDialog).not.toHaveAttribute("open", "");
  });

  test("preserves responsive geometry across 375px, 768px, 1440px and enforces >=44px coarse-pointer touch targets", async ({
    page,
    browser,
  }, testInfo) => {
    await loginViaUi(page, ADMIN_USER, ADMIN_PASS);
    await expect(page.getByRole("heading", { name: "Vista de Flota" })).toBeVisible();

    for (const vp of [
      { width: 375, height: 667 },
      { width: 768, height: 1024 },
      { width: 1440, height: 900 },
    ]) {
      await page.setViewportSize(vp);
      for (const route of ["/", "/operations"]) {
        await page.goto(route);
        await page.waitForLoadState("networkidle");
        const geom = await page.evaluate(() => ({
          overflow: document.documentElement.scrollWidth > window.innerWidth,
          scrollWidth: document.documentElement.scrollWidth,
          innerWidth: window.innerWidth,
        }));
        expect(
          geom.overflow,
          `Horizontal overflow on ${route} at ${vp.width}x${vp.height}: ${geom.scrollWidth} > ${geom.innerWidth}`
        ).toBe(false);
      }
    }

    // Coarse-pointer emulation (pointer: coarse) must render >=44px touch targets via Tailwind plugin
    const baseURL = testInfo.project.use.baseURL ?? "http://web:8080";
    const mobileCtx = await browser.newContext({
      baseURL,
      viewport: { width: 390, height: 844 },
      hasTouch: true,
      isMobile: true,
    });
    try {
      const mobilePage = await mobileCtx.newPage();
      await loginViaUi(mobilePage, ADMIN_USER, ADMIN_PASS);
      await expect(mobilePage.getByRole("heading", { name: "Vista de Flota" })).toBeVisible();

      const isCoarse = await mobilePage.evaluate(() => window.matchMedia("(pointer: coarse)").matches);
      expect(isCoarse).toBe(true);

      const headerTargets = [
        mobilePage.getByRole("button", { name: /Verificar WORM/i }),
        mobilePage.getByRole("button", { name: /Activar MFA|MFA ON/i }),
        mobilePage.getByRole("button", { name: /Cambiar contraseña/i }),
        mobilePage.getByRole("button", { name: "Cerrar sesión" }),
        mobilePage.getByRole("button", { name: "Anterior" }),
        mobilePage.getByRole("button", { name: "Siguiente" }),
      ];

      for (const target of headerTargets) {
        await expect(target).toBeVisible();
        const box = await target.boundingBox();
        expect(box, "Expected visible boundingBox for coarse-pointer target").not.toBeNull();
        expect(
          box!.height,
          `Touch target height ${box!.height}px is below 44px WCAG coarse-pointer minimum`
        ).toBeGreaterThanOrEqual(44);
      }
    } finally {
      await mobileCtx.close();
    }
  });
});
