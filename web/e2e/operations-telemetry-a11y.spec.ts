// SPDX-License-Identifier: GPL-3.0-only

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { expect, test } from "@playwright/test";
import {
  ADMIN_PASS,
  ADMIN_USER,
  apiAdminToken,
  createLargeTarGz,
  loginViaUi,
} from "./helpers";

test.describe("Operations Telemetry ({id} metrics) & 45MB Nginx Upload", () => {
  test("displays real >0 HTTP telemetry after /hosts/{id} calls and uploads 45MB bundle with 201", async ({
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
    // Write to a temp file and pass the path so Playwright streams via Chromium file handle instead of base64-encoding 45 MB over CDP.
    const bundleVersion = `3.1.${String(Date.now()).slice(-4)}`;
    const largeTarGz = createLargeTarGz(45 * 1024 * 1024);
    expect(largeTarGz.length).toBeGreaterThan(45 * 1024 * 1024);
    const bundlePath = path.join(os.tmpdir(), `lynis-large-${bundleVersion}.tar.gz`);
    fs.writeFileSync(bundlePath, largeTarGz);

    try {
      await page.locator("#bundle-tool").fill("lynis-large");
      await page.locator("#bundle-version").fill(bundleVersion);
      await page.locator("#bundle-file").setInputFiles(bundlePath);
      const uploadRespPromise = page.waitForResponse(
        (r) => r.url().includes("/api/v1/bundles/register") && r.request().method() === "POST",
        { timeout: 60_000 }
      );
      await page.getByRole("button", { name: /Registrar Bundle Portable/i }).click();
      const uploadResp = await uploadRespPromise;
      expect(uploadResp.status()).toBe(201);
      await expect(page.getByText(/Bundle portable registrado y publicado/i)).toBeVisible();
    } finally {
      fs.rmSync(bundlePath, { force: true });
    }
  });
});
