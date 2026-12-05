// SPDX-License-Identifier: GPL-3.0-only

import crypto from "node:crypto";
import fs from "node:fs";
import { expect, test } from "@playwright/test";
import {
  ADMIN_PASS,
  ADMIN_USER,
  apiAdminToken,
  createValidAirGapBundle,
  loginViaUi,
} from "./helpers";

test.describe("Fleet Filters, Air-Gap/POSIX Ingestion, ScoreTrendChart SVG, Reports & Credential Revocation", () => {
  test("ingests .bundle & collect_posix.sh JSON, renders real ScoreTrendChart SVG bbox, downloads all 4 report formats, and revokes agent credential", async ({
    page,
    request,
  }) => {
    const adminJwt = await apiAdminToken(request);
    const suffix = String(Date.now()).slice(-6);
    const bundleHostname = `srv-bundle-${suffix}`;
    const bundleMachineHash = crypto.createHash("sha256").update(bundleHostname).digest("hex");
    const posixHostname = `srv-posix-${suffix}`;
    const posixMachineHash = crypto.createHash("sha256").update(posixHostname).digest("hex");

    // 1. Login as admin and navigate to /import
    await loginViaUi(page, ADMIN_USER, ADMIN_PASS);
    await expect(page.getByRole("heading", { name: "Vista de Flota" })).toBeVisible();
    await page.getByRole("link", { name: "Importar Air-Gapped" }).click();
    await expect(page.getByRole("heading", { name: /Importador Air-Gapped/i })).toBeVisible();

    // 2. Upload TWO valid .bundle snapshots so ScoreTrendChart renders a multi-point SVG curve
    for (const snap of [
      { collectedAt: "2026-12-03T10:00:00.000Z", hardeningIndex: 64 },
      { collectedAt: "2026-12-04T10:00:00.000Z", hardeningIndex: 78 },
    ]) {
      const buf = createValidAirGapBundle({
        hostname: bundleHostname,
        machineIdHash: bundleMachineHash,
        collectedAt: snap.collectedAt,
        hardeningIndex: snap.hardeningIndex,
      });
      await page.locator('input[type="file"]').setInputFiles({
        name: `${bundleHostname}-${snap.hardeningIndex}.bundle`,
        mimeType: "application/gzip",
        buffer: buf,
      });
      await page.getByRole("button", { name: /Validar e Ingerir \.bundle/i }).click();
      await expect(page.getByText(/Snapshot verificado e ingerido correctamente/i)).toBeVisible();
    }

    // 3. Ingest a real collect_posix.sh-compatible JSON payload via Agentless form
    const posixPayload = JSON.stringify({
      hostname: posixHostname,
      machine_id_hash: posixMachineHash,
      environment: "prod",
      collected_at: "2026-12-04T11:00:00.000Z",
      agent_version: "agentless-posix-0.2.0",
      connectivity_mode: "agentless",
      probe: {
        os_family: "other",
        os_name: "Legacy UNIX",
        os_version: "2.6",
        kernel_version: "2.6.32-legacy",
        arch: "386",
        init_system: "sysvinit",
        capabilities: {
          package_manager: { status: "not_supported_on_os", reason: "legacy_unix", fallback_used: true },
        },
      },
      packages: [],
      network: { listening_sockets: [] },
      services: [{ name: "sshd", state: "running", init_system: "sysvinit" }],
      sysctl: { "net.ipv4.ip_forward": "0" },
      repos: { access_ok: null, gpg_verified: null, configured_sources: [] },
      lynis: { executed: false },
    });
    await page.getByLabel(/JSON de collect_posix\.sh/i).fill(posixPayload);
    await page.getByRole("button", { name: /Ingerir reporte Agentless/i }).click();
    await expect(page.getByText(/agentless_ssh/i)).toBeVisible();

    // 4. Filter fleet by mode & search hostname
    await page.getByRole("link", { name: "Flota", exact: true }).click();
    await page.locator("#flt-mode").selectOption("airgapped");
    await page.locator("#flt-search").fill(bundleHostname);
    await expect(page.getByRole("link", { name: bundleHostname })).toBeVisible();
    await page.getByRole("link", { name: bundleHostname }).click();

    // 5. Verify ScoreTrendChart SVG real rendered geometry via getBBox()
    await expect(page.getByRole("heading", { name: bundleHostname })).toBeVisible();
    const chartSvg = page.locator('svg[role="img"]').first();
    await expect(chartSvg).toBeVisible();
    const bbox = await chartSvg.evaluate((node) => {
      const svg = node as SVGSVGElement;
      const box = svg.getBBox();
      return { width: box.width, height: box.height };
    });
    expect(bbox.width).toBeGreaterThan(0);
    expect(bbox.height).toBeGreaterThan(0);

    // 6. Verify real file downloads for JSON, SARIF, Markdown, and Executive HTML reports
    for (const btnName of [
      "Exportar JSON",
      "Exportar SARIF",
      "Exportar Markdown",
      "Reporte Ejecutivo HTML",
    ]) {
      const downloadPromise = page.waitForEvent("download");
      await page.getByRole("button", { name: btnName }).click();
      const download = await downloadPromise;
      const filePath = await download.path();
      expect(filePath).toBeTruthy();
      const content = fs.readFileSync(filePath!, "utf8");
      expect(content.length).toBeGreaterThan(50);
    }

    // 7. Enroll a real agent host via API and revoke its credential through HostDetailPage UI
    const tokRes = await request.post("/api/v1/enrollments/tokens", {
      headers: { Authorization: `Bearer ${adminJwt}` },
      data: { label: `revoke-${suffix}`, environment: "prod", ttl_minutes: 30 },
    });
    expect(tokRes.status()).toBe(201);
    const { enrollment_token } = (await tokRes.json()) as { enrollment_token: string };

    const enrolledHostname = `srv-enrolled-${suffix}`;
    const regRes = await request.post("/api/v1/enrollments/register", {
      data: {
        enrollment_token,
        hostname: enrolledHostname,
        machine_id_hash: crypto.createHash("sha256").update(enrolledHostname).digest("hex"),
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
    expect(regRes.status()).toBe(201);
    const { host_id } = (await regRes.json()) as { host_id: string };

    await page.goto(`/hosts/${host_id}`);
    await expect(page.getByRole("heading", { name: enrolledHostname })).toBeVisible();
    await page.getByRole("button", { name: /Revocar credencial/i }).click();
    await page.getByRole("button", { name: /Confirmar revocación/i }).click();
    await expect(page.getByText("Credencial revocada")).toBeVisible();
  });
});
