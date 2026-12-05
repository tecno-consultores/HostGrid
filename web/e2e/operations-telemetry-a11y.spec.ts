// SPDX-License-Identifier: GPL-3.0-only

import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import {
  ADMIN_PASS,
  ADMIN_USER,
  apiAdminToken,
  createLargeTarGz,
  loginViaUi,
} from "./helpers";

test.describe("Operations Telemetry ({id} metrics), 45MB Nginx Upload, WCAG 2.2 AA & Responsive Geometry", () => {
  test("displays real >0 HTTP telemetry after /hosts/{id} calls, uploads 45MB bundle with 201, passes axe-core WCAG 2.2 AA with 0 violations, and preserves responsive layout", async ({
    page,
    request,
  }) => {
    const adminJwt = await apiAdminToken(request);
    // Trigger templated /api/v1/hosts/{id} traffic so Prometheus metrics emit {id} path labels
    const hostsRes = await request.get("/api/v1/hosts", {
      headers: { Authorization: `Bearer ${adminJwt}` },
    });
    expect(hostsRes.status()).toBe(200);
    const hostsJson = (await hostsRes.json()) as { items: Array<{ id: string }> };
    const probeHostId = hostsJson.items[0]?.id ?? "00000000-0000-4000-8000-000000000000";
    await request.get(`/api/v1/hosts/${probeHostId}`, {
      headers: { Authorization: `Bearer ${adminJwt}` },
    });

    await loginViaUi(page, ADMIN_USER, ADMIN_PASS);
    await expect(page.getByRole("heading", { name: "Vista de Flota" })).toBeVisible();

    // 1. Navigate to /operations and verify OpsTelemetryPanel shows real HTTP count > 0
    await page.getByRole("link", { name: "Operaciones" }).click();
    await expect(page.getByRole("heading", { name: /Operaciones y Administración RBAC/i })).toBeVisible();
    await expect(
      page.getByRole("heading", { name: /Observabilidad Prometheus y Entregas de Alertas/i })
    ).toBeVisible();

    const httpRequestsLabel = page.getByText("Peticiones HTTP", { exact: true });
    await expect(httpRequestsLabel).toBeVisible();
    const httpRequestsVal = await httpRequestsLabel
      .locator("..")
      .locator(".font-mono")
      .first()
      .textContent();
    expect(Number.parseInt(httpRequestsVal?.trim() ?? "0", 10)).toBeGreaterThan(0);

    // 2. Upload a real 45 MB valid .tar.gz tool bundle through Nginx (/tmp:size=96M, client_max_body_size 55m) -> 201 Created
    const bundleVersion = `3.1.${String(Date.now()).slice(-4)}`;
    const largeTarGz = createLargeTarGz(45 * 1024 * 1024);
    expect(largeTarGz.length).toBeGreaterThan(45 * 1024 * 1024);

    await page.locator("#bundle-tool").fill("lynis-large");
    await page.locator("#bundle-version").fill(bundleVersion);
    await page.locator("#bundle-file").setInputFiles({
      name: `lynis-large-${bundleVersion}.tar.gz`,
      mimeType: "application/gzip",
      buffer: largeTarGz,
    });
    const uploadRespPromise = page.waitForResponse(
      (r) => r.url().includes("/api/v1/bundles/register") && r.request().method() === "POST",
      { timeout: 60_000 }
    );
    await page.getByRole("button", { name: /Registrar Bundle Portable/i }).click();
    const uploadResp = await uploadRespPromise;
    expect(uploadResp.status()).toBe(201);
    await expect(page.getByText(/Bundle portable registrado y publicado/i)).toBeVisible();

    // 3. WCAG 2.2 AA audit via @axe-core/playwright (0 violations across all primary routes)
    for (const route of ["/", "/cves", "/import", "/governance", "/telemetry", "/operations"]) {
      await page.goto(route);
      await page.waitForLoadState("networkidle");
      const axeResults = await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"])
        .analyze();
      expect(
        axeResults.violations,
        `WCAG violations on ${route}: ${JSON.stringify(axeResults.violations, null, 2)}`
      ).toEqual([]);
    }

    // 4. Responsive geometry check at 375x667, 768x1024, 1440x900: zero horizontal overflow & zero stray ": " pseudo-prefix
    for (const vp of [
      { width: 375, height: 667 },
      { width: 768, height: 1024 },
      { width: 1440, height: 900 },
    ]) {
      await page.setViewportSize(vp);
      await page.goto("/");
      await page.waitForLoadState("networkidle");
      const geom = await page.evaluate(() => {
        const overflow = document.documentElement.scrollWidth > window.innerWidth;
        const strayColonCells: string[] = [];
        document.querySelectorAll("table.hg-data-table td").forEach((td) => {
          const beforeContent = window.getComputedStyle(td, "::before").content;
          if (beforeContent === '": "' || beforeContent === '":"') {
            strayColonCells.push(td.textContent?.trim() ?? "");
          }
        });
        return { overflow, scrollWidth: document.documentElement.scrollWidth, innerWidth: window.innerWidth, strayColonCells };
      });
      expect(geom.overflow, `Horizontal overflow at ${vp.width}x${vp.height}: ${geom.scrollWidth} > ${geom.innerWidth}`).toBe(false);
      expect(geom.strayColonCells, `Stray ': ' td::before at ${vp.width}x${vp.height}`).toEqual([]);
    }
  });
});
