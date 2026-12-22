// SPDX-License-Identifier: GPL-3.0-only

import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../App";
import { setStoredToken } from "../api/client";
import { AuthProvider } from "../context/AuthContext";

function mockJson(body: unknown, status = 200): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const ADMIN_USER = {
  id: "u-admin",
  username: "admin_u",
  email: "admin@example.local",
  role: "admin",
  is_active: true,
  mfa_enabled: true,
};

const SAMPLE_HOST = {
  id: "h1",
  hostname: "srv-prod-01.internal",
  os_family: "debian",
  os_name: "Debian GNU/Linux",
  os_version: "12",
  kernel_version: "6.1.0",
  arch: "amd64",
  init_system: "systemd",
  connectivity_mode: "lan",
  environment: "prod",
  eol_status: "supported",
  eol_date: "2028-06-10",
  repo_access_ok: true,
  gpg_verified: true,
  last_hardening_index: 84,
  last_hardening_delta: 2,
  last_lynis_version: "3.1.4",
  critical_cves_count: 1,
  high_cves_count: 0,
  last_seen_at: "2026-12-04T20:00:00.000Z",
};

describe("HostGrid v0.2.0 API-UI Parity, CRUD Lifecycle, and Pagination", () => {
  afterEach(() => {
    setStoredToken(null);
    vi.restoreAllMocks();
  });

  it("uses SQL FleetKpiSummary, supports host edit/delete, and paginates FleetPage", async () => {
    setStoredToken("jwt-admin");
    let currentHosts = [SAMPLE_HOST];
    const patchBodies: Record<string, unknown>[] = [];
    const deletedIds: string[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url.endsWith("/api/v1/auth/me")) return Promise.resolve(mockJson(ADMIN_USER));
      if (url.startsWith("/api/v1/hosts?")) {
        return Promise.resolve(
          mockJson({
            items: currentHosts,
            total: 120,
            limit: 25,
            offset: 0,
            summary: {
              total_hosts: 120,
              eol_hosts: 14,
              total_critical_cves: 37,
              avg_hardening_index: 79.4,
            },
          })
        );
      }
      if (url.endsWith("/api/v1/hosts/h1") && method === "PATCH") {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        patchBodies.push(body);
        currentHosts = [{ ...SAMPLE_HOST, hostname: String(body.hostname ?? SAMPLE_HOST.hostname) }];
        return Promise.resolve(
          mockJson({
            ...currentHosts[0],
            machine_id_hash: "a".repeat(64),
            capabilities: {},
            latest_snapshot_id: null,
            latest_snapshot_at: null,
            total_snapshots: 0,
            has_active_credential: true,
          })
        );
      }
      if (url.endsWith("/api/v1/hosts/h1") && method === "DELETE") {
        deletedIds.push("h1");
        currentHosts = [];
        return Promise.resolve(mockJson(null, 204));
      }
      return Promise.resolve(mockJson({ items: [], total: 0, limit: 25, offset: 0 }));
    });

    const user = userEvent.setup({ delay: null });
    render(
      <MemoryRouter initialEntries={["/"]}>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText("120")).toBeInTheDocument();
    expect(screen.getByText("14")).toBeInTheDocument();
    expect(screen.getByText("37")).toBeInTheDocument();
    expect(screen.getByText("79/100")).toBeInTheDocument();
    expect(screen.getByRole("option", { name: /Otro/i })).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: /Paginación/i })).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Editar srv-prod-01\.internal/i }));
    const hostInput = screen.getByLabelText(/Hostname del servidor/i);
    await user.clear(hostInput);
    await user.type(hostInput, "srv-prod-renamed.internal");
    await user.click(screen.getByRole("button", { name: /Guardar cambios/i }));
    expect(await screen.findByText("srv-prod-renamed.internal")).toBeInTheDocument();
    expect(patchBodies[0]).toMatchObject({ hostname: "srv-prod-renamed.internal" });

    await user.click(screen.getByRole("button", { name: /Eliminar srv-prod-renamed\.internal/i }));
    await user.click(screen.getByRole("button", { name: /Confirmar eliminación/i }));
    await waitFor(() => expect(deletedIds).toEqual(["h1"]));
  });

  it("requires explicit TOTP secret generation, renders offline QR SVG, regenerates recovery codes, and opens /telemetry for viewer", async () => {
    setStoredToken("jwt-viewer");
    let enrollCalls = 0;
    let regenCalls = 0;
    let mfaEnabled = false;

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url.endsWith("/api/v1/auth/me")) {
        return Promise.resolve(
          mockJson({
            id: "u-v",
            username: "viewer_u",
            email: "viewer@example.local",
            role: "viewer",
            is_active: true,
            mfa_enabled: mfaEnabled,
          })
        );
      }
      if (url.endsWith("/api/v1/auth/mfa/enroll") && method === "POST") {
        enrollCalls += 1;
        return Promise.resolve(
          mockJson({
            secret_b32: "JBSWY3DPEHPK3PXP", // qa-secret-fixture-ok
            otpauth_uri: "otpauth://totp/HostGrid:viewer_u?secret=JBSWY3DPEHPK3PXP&issuer=HostGrid", // qa-secret-fixture-ok
            issuer: "HostGrid",
            digits: 6,
            period_sec: 30,
          })
        );
      }
      if (url.endsWith("/api/v1/auth/mfa/confirm") && method === "POST") {
        mfaEnabled = true;
        return Promise.resolve(
          mockJson({
            mfa_enabled: true,
            recovery_codes: ["AAAA-BBBB-CCCC-DDDD"],
            session: {
              access_token: "jwt-v-mfa",
              token_type: "bearer",
              expires_at: "2026-12-05T00:00:00.000Z",
              user: {
                id: "u-v",
                username: "viewer_u",
                email: "viewer@example.local",
                role: "viewer",
                is_active: true,
                mfa_enabled: true,
              },
            },
          })
        );
      }
      if (url.endsWith("/api/v1/auth/mfa/recovery-codes/regenerate") && method === "POST") {
        regenCalls += 1;
        return Promise.resolve(
          mockJson({
            mfa_enabled: true,
            recovery_codes: ["EEEE-FFFF-1111-2222"],
            session: {
              access_token: "jwt-v-regen",
              token_type: "bearer",
              expires_at: "2026-12-05T00:00:00.000Z",
              user: {
                id: "u-v",
                username: "viewer_u",
                email: "viewer@example.local",
                role: "viewer",
                is_active: true,
                mfa_enabled: true,
              },
            },
          })
        );
      }
      if (url.endsWith("/api/v1/ops/metrics")) {
        return Promise.resolve(new Response("hostgrid_hosts_total 5\n", { status: 200 }));
      }
      return Promise.resolve(mockJson({ items: [], total: 0, limit: 25, offset: 0 }));
    });

    const user = userEvent.setup({ delay: null });
    render(
      <MemoryRouter initialEntries={["/import"]}>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    // AirGapImportPage disables controls for viewer
    expect(await screen.findByLabelText(/JSON de collect_posix\.sh/i)).toBeDisabled();
    expect(screen.getByRole("button", { name: /Validar e Ingerir \.bundle/i })).toBeDisabled();

    // Viewer can navigate to Telemetría without needing /operations
    await user.click(screen.getByRole("link", { name: /Telemetría/i }));
    expect(await screen.findByText(/Observabilidad Prometheus/i)).toBeInTheDocument();

    // Opening MFA dialog does NOT auto-call /mfa/enroll
    await user.click(screen.getByRole("button", { name: /Activar MFA/i }));
    expect(enrollCalls).toBe(0);
    await user.click(screen.getByRole("button", { name: /Generar secreto TOTP/i }));
    expect(await screen.findByText("JBSWY3DPEHPK3PXP")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /Código QR TOTP/i })).toBeInTheDocument();
    expect(enrollCalls).toBe(1);

    await user.type(screen.getByLabelText(/Confirmar con código TOTP/i), "123456");
    await user.click(screen.getByRole("button", { name: /Confirmar y activar MFA/i }));
    expect(await screen.findByText("AAAA-BBBB-CCCC-DDDD")).toBeInTheDocument();

    // Close and reopen MFA dialog to regenerate recovery codes
    const mfaDlg = screen.getByRole("heading", { name: /Gestionar MFA TOTP/i }).closest("dialog");
    expect(mfaDlg).not.toBeNull();
    await user.click(within(mfaDlg as HTMLElement).getByRole("button", { name: /Cerrar/i }));
    await user.click(screen.getByRole("button", { name: /MFA ON/i }));
    await user.type(screen.getByLabelText(/Código Step-Up para regenerar códigos/i), "AAAA-BBBB-CCCC-DDDD");
    await user.click(screen.getByRole("button", { name: /Regenerar códigos de recuperación/i }));
    expect(await screen.findByText("EEEE-FFFF-1111-2222")).toBeInTheDocument();
    expect(regenCalls).toBe(1);
  });

  it("supports 19-char recovery Step-Up MFA, PatchPlan detail/cancel, sync-feed, JSON export, and operations CRUD", async () => {
    setStoredToken("jwt-admin");
    let pkgFetches = 0;
    let syncFeedCalled = false;
    let planCancelled = false;
    let planDetailFetched = false;
    let tokenRevoked = false;
    let bundleToggled = false;
    let bundleDownloaded = false;
    let webhookUpdated = false;
    const stepUpReceived: string[] = [];

    const createObjectURLSpy = vi.fn().mockReturnValue("blob:hostgrid");
    const revokeObjectURLSpy = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { configurable: true, value: createObjectURLSpy });
    Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: revokeObjectURLSpy });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const hdrs = new Headers(init?.headers);
      if (url.endsWith("/api/v1/auth/me")) return Promise.resolve(mockJson(ADMIN_USER));
      if (url.endsWith("/api/v1/hosts/h1") && method === "GET") {
        return Promise.resolve(
          mockJson({
            ...SAMPLE_HOST,
            machine_id_hash: "a".repeat(64),
            capabilities: {},
            latest_snapshot_id: "s1",
            latest_snapshot_at: "2026-12-04T20:00:00.000Z",
            total_snapshots: 1,
            has_active_credential: true,
          })
        );
      }
      if (url.includes("/api/v1/hosts/h1/snapshots")) {
        return Promise.resolve(
          mockJson({
            items: [
              {
                id: "s1",
                host_id: "h1",
                previous_snapshot_id: null,
                ingestion_source: "agent_push",
                agent_version: "0.2.0",
                collected_at: "2026-12-04T20:00:00.000Z",
                ingested_at: "2026-12-04T20:00:01.000Z",
                hardening_index: 84,
                lynis_version: "3.1.4",
                tests_executed: 120,
                tests_skipped: 0,
                warnings_count: 0,
                suggestions_count: 0,
                critical_cves_count: 0,
                high_cves_count: 0,
                bundle_sha256: null,
              },
            ],
            total: 1,
            limit: 50,
            offset: 0,
          })
        );
      }
      if (url.includes("/api/v1/hosts/h1/packages")) {
        pkgFetches += 1;
        return Promise.resolve(mockJson({ items: [], total: 0, limit: 50, offset: 0 }));
      }
      if (url.includes("/api/v1/snapshots/s1/findings")) {
        return Promise.resolve(mockJson({ detail: "Falla simulada 503" }, 503));
      }
      if (url.includes("/api/v1/snapshots/s1/drift")) {
        return Promise.resolve(
          mockJson({
            snapshot_id: "s1",
            previous_snapshot_id: null,
            hardening_index_current: 84,
            hardening_index_previous: null,
            hardening_index_delta: null,
            summary: { new: 0, resolved: 0, persisted: 0 },
            items: [],
          })
        );
      }
      if (url.endsWith("/api/v1/reports/hosts/h1?format=json")) {
        return Promise.resolve(mockJson({ host: "srv-prod-01.internal", findings: [] }));
      }
      if (url.endsWith("/api/v1/cves/sync-feed") && method === "POST") {
        syncFeedCalled = true;
        return Promise.resolve(mockJson({ upserted: 1 }));
      }
      if (url.startsWith("/api/v1/patching/plans?") && method === "GET") {
        return Promise.resolve(
          mockJson({
            items: [
              {
                id: "plan-failed-dr",
                title: "Plan Fallido DryRun",
                target_host_ids: ["h1"],
                packages: ["openssl"],
                canary_percent: 50,
                status: "FAILED_DRY_RUN",
                created_by: "u-op",
                created_by_username: "op_u",
                created_at: "2026-12-04T20:00:00.000Z",
                updated_at: "2026-12-04T20:00:00.000Z",
                precheck: { passed: true, eligible_host_ids: ["h1"], blocked_host_ids: [] },
                policy: { canary_percent: 50, max_wave_percent: 50, safe_mode_enabled: true },
                waves: [{ wave_number: 1, is_canary: true, host_ids: ["h1"] }],
                active_wave_number: null,
                dry_run_report: { ready_for_approval: false },
                wave_reports: [],
                approvals: [],
              },
              {
                id: "plan-ready-cancel",
                title: "Plan Listo Cancelable",
                target_host_ids: ["h1"],
                packages: ["curl"],
                canary_percent: 50,
                status: planCancelled ? "CANCELLED" : "DRY_RUN_READY",
                created_by: "u-op",
                created_by_username: "op_u",
                created_at: "2026-12-04T20:00:00.000Z",
                updated_at: "2026-12-04T20:00:00.000Z",
                precheck: { passed: true, eligible_host_ids: ["h1"], blocked_host_ids: [] },
                policy: { canary_percent: 50, max_wave_percent: 50, safe_mode_enabled: true },
                waves: [{ wave_number: 1, is_canary: true, host_ids: ["h1"] }],
                active_wave_number: null,
                dry_run_report: null,
                wave_reports: [],
                approvals: [],
              },
            ],
            total: 2,
            limit: 25,
            offset: 0,
          })
        );
      }
      if (url.endsWith("/api/v1/patching/plans/plan-failed-dr") && method === "GET") {
        planDetailFetched = true;
        return Promise.resolve(
          mockJson({
            id: "plan-failed-dr",
            title: "Plan Fallido DryRun",
            target_host_ids: ["h1"],
            packages: ["openssl"],
            canary_percent: 50,
            status: "FAILED_DRY_RUN",
            created_by: "u-op",
            created_by_username: "op_u",
            created_at: "2026-12-04T20:00:00.000Z",
            updated_at: "2026-12-04T20:00:00.000Z",
            precheck: { passed: true, eligible_host_ids: ["h1"], blocked_host_ids: [] },
            policy: { canary_percent: 50, max_wave_percent: 50, safe_mode_enabled: true },
            waves: [{ wave_number: 1, is_canary: true, host_ids: ["h1"] }],
            active_wave_number: null,
            dry_run_report: { ready_for_approval: false, detail: "dependency conflict" },
            wave_reports: [],
            approvals: [],
          })
        );
      }
      if (url.endsWith("/api/v1/patching/plans/plan-ready-cancel/cancel") && method === "POST") {
        planCancelled = true;
        return Promise.resolve(
          mockJson({
            id: "plan-ready-cancel",
            title: "Plan Listo Cancelable",
            target_host_ids: ["h1"],
            packages: ["curl"],
            canary_percent: 50,
            status: "CANCELLED",
            created_by: "u-op",
            created_by_username: "op_u",
            created_at: "2026-12-04T20:00:00.000Z",
            updated_at: "2026-12-04T20:01:00.000Z",
            precheck: { passed: true, eligible_host_ids: ["h1"], blocked_host_ids: [] },
            policy: { canary_percent: 50, max_wave_percent: 50, safe_mode_enabled: true },
            waves: [{ wave_number: 1, is_canary: true, host_ids: ["h1"] }],
            active_wave_number: null,
            dry_run_report: null,
            wave_reports: [],
            approvals: [],
          })
        );
      }
      if (url.startsWith("/api/v1/enrollments/tokens") && method === "GET") {
        return Promise.resolve(
          mockJson({
            items: tokenRevoked
              ? []
              : [
                  {
                    id: "tok-1",
                    label: "dmz-wave-1",
                    environment: "dmz",
                    created_by: "u-admin",
                    expires_at: "2026-12-05T00:00:00.000Z",
                    used_at: null,
                    used_by_host_id: null,
                    status: "active",
                    created_at: "2026-12-04T20:00:00.000Z",
                  },
                ],
            total: tokenRevoked ? 0 : 1,
            limit: 25,
            offset: 0,
          })
        );
      }
      if (url.endsWith("/api/v1/enrollments/tokens/tok-1") && method === "DELETE") {
        tokenRevoked = true;
        return Promise.resolve(mockJson(null, 204));
      }
      if (url.startsWith("/api/v1/bundles?") && method === "GET") {
        return Promise.resolve(
          mockJson({
            items: [
              {
                id: "b-1",
                tool_name: "lynis",
                version: "3.1.4",
                arch: "noarch",
                filename: "lynis-3.1.4.tar.gz",
                sha256: "a".repeat(64),
                size_bytes: 1024,
                is_active: !bundleToggled,
                published_at: "2026-12-04T20:00:00.000Z",
                download_url: "/api/v1/bundles/lynis/3.1.4/download?arch=noarch",
              },
            ],
            total: 1,
            limit: 25,
            offset: 0,
          })
        );
      }
      if (url.endsWith("/api/v1/bundles/b-1") && method === "PATCH") {
        bundleToggled = true;
        return Promise.resolve(
          mockJson({
            id: "b-1",
            tool_name: "lynis",
            version: "3.1.4",
            arch: "noarch",
            filename: "lynis-3.1.4.tar.gz",
            sha256: "a".repeat(64),
            size_bytes: 1024,
            is_active: false,
            published_at: "2026-12-04T20:00:00.000Z",
            download_url: "/api/v1/bundles/lynis/3.1.4/download?arch=noarch",
          })
        );
      }
      if (url.includes("/api/v1/bundles/lynis/3.1.4/download")) {
        bundleDownloaded = true;
        return Promise.resolve(
          new Response("gzip-bytes", { status: 200, headers: { "X-HostGrid-SHA256": "a".repeat(64) } })
        );
      }
      if (url.endsWith("/api/v1/vault/status")) {
        return Promise.resolve(
          mockJson({
            active_kid: "k1",
            keyring_kids: ["k1"],
            key_source: "keyring",
            protected_secrets_count: 1,
            needs_rotation_count: 0,
          })
        );
      }
      if (url.endsWith("/api/v1/vault/rotate-secrets") && method === "POST") {
        stepUpReceived.push(hdrs.get("X-HostGrid-StepUp-Code") ?? "");
        return Promise.resolve(mockJson({ active_kid: "k1", rotated_count: 0, already_current_count: 1 }));
      }
      if (url.startsWith("/api/v1/alerts/webhooks") && method === "GET") {
        return Promise.resolve(
          mockJson({
            items: [
              {
                id: "wh-1",
                name: webhookUpdated ? "SOC SIEM Updated" : "SOC SIEM",
                target_url: "https://siem.example.com/hook",
                events: ["cve.critical_exposed"],
                is_active: true,
                vault_kid: "k1",
                created_at: "2026-12-04T20:00:00.000Z",
                updated_at: "2026-12-04T20:00:00.000Z",
              },
            ],
            total: 1,
            limit: 25,
            offset: 0,
          })
        );
      }
      if (url.endsWith("/api/v1/alerts/webhooks/wh-1") && method === "PATCH") {
        webhookUpdated = true;
        return Promise.resolve(
          mockJson({
            id: "wh-1",
            name: "SOC SIEM Updated",
            target_url: "https://siem.example.com/hook",
            events: ["cve.critical_exposed"],
            is_active: true,
            vault_kid: "k1",
            created_at: "2026-12-04T20:00:00.000Z",
            updated_at: "2026-12-04T20:05:00.000Z",
          })
        );
      }
      return Promise.resolve(mockJson({ items: [], total: 0, limit: 25, offset: 0 }));
    });

    const user = userEvent.setup({ delay: null });
    render(
      <MemoryRouter initialEntries={["/hosts/h1"]}>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    // HostDetail: Export JSON + honest HTML label + explicit 5xx findings error + single package fetch
    expect(await screen.findByRole("button", { name: /^Exportar JSON$/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Reporte Ejecutivo HTML$/i })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Exportar JSON$/i }));
    await waitFor(() => expect(createObjectURLSpy).toHaveBeenCalled());

    await user.click(screen.getByRole("tab", { name: "Hallazgos Deduplicados" }));
    expect(await screen.findByText(/Falla simulada 503/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/Filtrar por categoría/i)).toBeInTheDocument();
    expect(pkgFetches).toBeLessThanOrEqual(1);

    // CveSearchPage: sync-feed normalized format
    await user.click(screen.getByRole("link", { name: /Búsqueda CVE/i }));
    await user.click(await screen.findByText(/Sincronización Offline de Feeds CVE/i));
    await user.selectOptions(screen.getByLabelText(/Formato del feed offline/i), "normalized");
    const feedArea = screen.getByLabelText(/Contenido exportado/i);
    await user.click(feedArea);
    await user.paste('[{"cve_id":"CVE-2026-0001","ecosystem":"Debian:12","package_name":"openssl"}]');
    await user.click(screen.getByRole("button", { name: /Importar Feed Offline/i }));
    await waitFor(() => expect(syncFeedCalled).toBe(true));

    // GovernancePage: Ver Detalle on terminal FAILED_DRY_RUN (no Cancel button) + Cancelar Plan on DRY_RUN_READY
    await user.click(screen.getByRole("link", { name: /Gobernanza/i }));
    expect(await screen.findByText("Plan Fallido DryRun")).toBeInTheDocument();
    expect(screen.getByText("Plan Listo Cancelable")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Ver detalle de Plan Fallido DryRun/i }));
    expect(await screen.findByText(/dependency conflict/i)).toBeInTheDocument();
    expect(planDetailFetched).toBe(true);
    const detailDlg = screen.getByText(/dependency conflict/i).closest("dialog");
    await user.click(within(detailDlg as HTMLElement).getByRole("button", { name: /Cerrar/i }));

    // Only the DRY_RUN_READY plan renders Cancelar Plan (FAILED_DRY_RUN is terminal)
    const cancelBtns = screen.getAllByRole("button", { name: /Cancelar Plan/i });
    expect(cancelBtns).toHaveLength(1);
    await user.click(cancelBtns[0]!);
    await waitFor(() => expect(planCancelled).toBe(true));

    // OperationsPage: 19-char Step-Up MFA + token revoke + bundle download/toggle + webhook edit
    await user.click(screen.getByRole("link", { name: /^Operaciones$/i }));
    const vaultInput = await screen.findByLabelText(/Código Step-Up MFA/i);
    expect(vaultInput).toHaveAttribute("maxLength", "24");
    await user.type(vaultInput, "AAAA-BBBB-CCCC-DDDD");
    await user.click(screen.getByRole("button", { name: /Rotar secretos al kid activo/i }));
    await waitFor(() => expect(stepUpReceived).toContain("AAAA-BBBB-CCCC-DDDD"));

    await user.click(screen.getByRole("button", { name: /Revocar token dmz-wave-1/i }));
    await user.click(screen.getByRole("button", { name: /Confirmar revocación de token/i }));
    await waitFor(() => expect(tokenRevoked).toBe(true));

    await user.click(screen.getByRole("button", { name: /Descargar lynis 3\.1\.4/i }));
    await waitFor(() => expect(bundleDownloaded).toBe(true));

    await user.click(screen.getByRole("button", { name: /Desactivar bundle lynis 3\.1\.4/i }));
    await waitFor(() => expect(bundleToggled).toBe(true));

    await user.click(screen.getByRole("button", { name: /Editar webhook SOC SIEM/i }));
    const editWhName = screen.getByLabelText(/Editar nombre del webhook/i);
    await user.clear(editWhName);
    await user.type(editWhName, "SOC SIEM Updated");
    await user.click(screen.getByRole("button", { name: /Guardar webhook/i }));
    await waitFor(() => expect(webhookUpdated).toBe(true));
  });
});
