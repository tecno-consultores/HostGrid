// SPDX-License-Identifier: GPL-3.0-only

import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Link, MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, hostGridApi, setStoredToken } from "../../api/client";
import { AuthProvider } from "../../context/AuthContext";
import { HostDetailPage } from "../HostDetailPage";
import { DriftTab } from "../host-detail/DriftTab";
import { FindingsTab } from "../host-detail/FindingsTab";
import { HostHeaderCard } from "../host-detail/HostHeaderCard";
import { PackagesTab } from "../host-detail/PackagesTab";
import { RevokeCredentialDialog } from "../host-detail/RevokeCredentialDialog";

describe("HostDetailPage and subcomponents", () => {
  afterEach(() => {
    setStoredToken(null);
    vi.restoreAllMocks();
  });

  it("renders error state on HostDetailPage when host lookup fails", async () => {
    setStoredToken("jwt-op");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u1",
      username: "op",
      email: "op@hostgrid.local",
      role: "operator",
      is_active: true,
    });
    vi.spyOn(hostGridApi, "getHost").mockRejectedValueOnce(new ApiError(404, "Host no encontrado"));
    vi.spyOn(hostGridApi, "listHostSnapshots").mockResolvedValueOnce({
      items: [],
      total: 0,
      limit: 50,
      offset: 0,
    });

    render(
      <MemoryRouter initialEntries={["/hosts/missing"]}>
        <AuthProvider>
          <Routes>
            <Route path="/hosts/:hostId" element={<HostDetailPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText(/Host no encontrado/i)).toBeInTheDocument();
  });

  it("unit tests HostHeaderCard, FindingsTab, DriftTab, PackagesTab, and RevokeCredentialDialog directly", async () => {
    const user = userEvent.setup();
    vi.spyOn(hostGridApi, "listSnapshotFindings").mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "getSnapshotDrift").mockRejectedValueOnce(
      new ApiError(500, "Drift error")
    );
    vi.spyOn(hostGridApi, "listHostPackages").mockRejectedValueOnce(
      new ApiError(500, "Packages error")
    );

    const dialogRef = { current: null as HTMLDialogElement | null };
    const noop = vi.fn();

    render(
      <MemoryRouter>
        <HostHeaderCard
          host={{
            id: "h1",
            hostname: "srv-1",
            machine_id_hash: "a".repeat(64),
            os_family: "debian",
            os_name: "Debian",
            os_version: "12",
            kernel_version: "6.1.0",
            arch: "amd64",
            init_system: "systemd",
            connectivity_mode: "lan",
            environment: "prod",
            eol_status: "supported",
            eol_date: null,
            repo_access_ok: true,
            gpg_verified: false,
            last_hardening_index: 80,
            last_hardening_delta: 0,
            last_lynis_version: "3.1.4",
            critical_cves_count: 0,
            high_cves_count: 0,
            last_seen_at: null,
            capabilities: {},
            latest_snapshot_id: "s1",
            latest_snapshot_at: "2026-12-04T20:00:00.000Z",
            total_snapshots: 1,
            has_active_credential: true,
          }}
          snapshots={[]}
          selectedSnapshotId="s1"
          canOperate={true}
          onSelectSnapshot={noop}
          onDownloadJson={noop}
          onDownloadSarif={noop}
          onDownloadMarkdown={noop}
          onDownloadHtml={noop}
          onOpenRevoke={noop}
        />
        <FindingsTab snapshotId="s1" />
        <DriftTab snapshotId="s1" />
        <PackagesTab hostId="h1" hostname="srv-1" latestSnapshotAt="2026-12-04T20:00:00.000Z" />
        <RevokeCredentialDialog
          dialogRef={dialogRef}
          hostname="srv-1"
          rationale="Motivo válido"
          revoking={false}
          error={null}
          onChangeRationale={noop}
          onClose={noop}
          onSubmit={(e) => e.preventDefault()}
        />
      </MemoryRouter>
    );

    expect(screen.getByText("GPG sin verificar")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText(/Filtrar por severidad/i), "info");
    await user.selectOptions(screen.getByLabelText(/Filtrar por categoría/i), "ssh");
    expect(await screen.findByText(/Drift error/i)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText(/Packages error/i)).toBeInTheDocument());
  });

  it("covers keyboard tab navigation, snapshot pagination, report errors, revoke validation, and subcomponent data branches", async () => {
    setStoredToken("jwt-op");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u1",
      username: "op",
      email: "op@hostgrid.local",
      role: "operator",
      is_active: true,
    });
    vi.spyOn(hostGridApi, "getHost").mockResolvedValue({
      id: "h1",
      hostname: "srv-full",
      machine_id_hash: "b".repeat(64),
      os_family: "debian",
      os_name: "Debian",
      os_version: "12",
      kernel_version: "6.1.0",
      arch: "amd64",
      init_system: "systemd",
      connectivity_mode: "lan",
      environment: "prod",
      eol_status: "supported",
      eol_date: null,
      repo_access_ok: true,
      gpg_verified: true,
      last_hardening_index: 75,
      last_hardening_delta: 2,
      last_lynis_version: "3.1.4",
      critical_cves_count: 0,
      high_cves_count: 1,
      last_seen_at: "2026-12-04T20:00:00.000Z",
      capabilities: {
        lynis: { status: "error", reason: "timeout", fallback_used: false },
      },
      latest_snapshot_id: "s1",
      latest_snapshot_at: "2026-12-04T20:00:00.000Z",
      total_snapshots: 60,
      has_active_credential: true,
    });
    vi.spyOn(hostGridApi, "listHostSnapshots")
      .mockResolvedValueOnce({
        items: [
          {
            id: "s1",
            host_id: "h1",
            previous_snapshot_id: "s0",
            ingestion_source: "agent_pull",
            agent_version: "0.2.0",
            collected_at: "2026-12-04T20:00:00.000Z",
            ingested_at: "2026-12-04T20:00:01.000Z",
            hardening_index: 75,
            lynis_version: "3.1.4",
            tests_executed: 100,
            tests_skipped: 2,
            warnings_count: 1,
            suggestions_count: 3,
            critical_cves_count: 0,
            high_cves_count: 1,
            bundle_sha256: null,
          },
        ],
        total: 60,
        limit: 50,
        offset: 0,
      })
      .mockRejectedValueOnce(new ApiError(500, "Error paginando snapshots"));
    vi.spyOn(hostGridApi, "exportHostReport").mockRejectedValueOnce(new ApiError(500, "Error JSON"));
    vi.spyOn(hostGridApi, "exportHostTextReport").mockRejectedValueOnce(new ApiError(500, "Error MD"));
    vi.spyOn(hostGridApi, "revokeHostCredential").mockRejectedValueOnce(new ApiError(500, "Error revocando"));
    vi.spyOn(hostGridApi, "listSnapshotFindings").mockRejectedValueOnce(new ApiError(500, "Findings 500"));
    vi.spyOn(hostGridApi, "getSnapshotDrift").mockResolvedValueOnce({
      snapshot_id: "s1",
      previous_snapshot_id: "s0",
      hardening_index_current: 75,
      hardening_index_previous: 77,
      hardening_index_delta: -2,
      summary: { new: 1, resolved: 1, persisted: 1 },
      items: [
        { status: "new", fingerprint: "fp1", severity: "high", previous_severity: null, category: "cve", title: "Nuevo" },
        { status: "resolved", fingerprint: "fp2", severity: "low", previous_severity: "low", category: "ssh", title: "Resuelto" },
        { status: "persisted", fingerprint: "fp3", severity: "info", previous_severity: "info", category: "kernel", title: "Persistente" },
      ],
    });
    vi.spyOn(hostGridApi, "listHostPackages").mockResolvedValue({
      items: [
        {
          name: "openssl",
          source_package: "openssl",
          epoch: "1",
          version: "3.0.11",
          release: "1deb12",
          arch: "amd64",
          package_manager: "dpkg",
        },
        {
          name: "busybox",
          source_package: null,
          epoch: "",
          version: "1.36.1",
          release: "",
          arch: "amd64",
          package_manager: "apk",
        },
      ],
      total: 2,
      limit: 50,
      offset: 0,
    });

    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={["/hosts/h1"]}>
        <AuthProvider>
          <Routes>
            <Route path="/hosts/:hostId" element={<HostDetailPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText("srv-full")).toBeInTheDocument();

    // Snapshot pagination error
    await user.click(screen.getByRole("button", { name: /Siguiente/i }));
    expect(await screen.findByText(/Error paginando snapshots/i)).toBeInTheDocument();

    // Export errors
    await user.click(screen.getByRole("button", { name: /Exportar JSON/i }));
    expect(await screen.findByText(/Error JSON/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Exportar Markdown/i }));
    expect(await screen.findByText(/Error MD/i)).toBeInTheDocument();

    // Revoke short rationale & API error + cancel
    await user.click(screen.getByRole("button", { name: /Revocar credencial/i }));
    const rationaleInput = screen.getByLabelText(/Justificación para bitácora WORM/i);
    await user.clear(rationaleInput);
    await user.type(rationaleInput, "ab");
    await user.click(screen.getByRole("button", { name: /Confirmar revocación/i }));
    expect(await screen.findByText(/al menos 3 caracteres/i)).toBeInTheDocument();
    await user.type(rationaleInput, "cd");
    await user.click(screen.getByRole("button", { name: /Confirmar revocación/i }));
    expect(await screen.findByText(/Error revocando/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Cancelar/i }));

    // Keyboard tab navigation: ArrowRight, ArrowLeft, End, Home
    const tabOverview = screen.getByRole("tab", { name: /Capacidades/i });
    Object.defineProperty(tabOverview, "scrollIntoView", { value: vi.fn(), configurable: true });
    tabOverview.focus();
    await user.keyboard("{ArrowRight}{ArrowLeft}{End}{Home}");
    await user.selectOptions(screen.getByLabelText(/Snapshot:/i), "s1");
    await user.click(screen.getByRole("tab", { name: /Hallazgos/i }));
    expect(await screen.findByText(/Findings 500/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Vista Técnica/i }));
    await user.click(screen.getByRole("button", { name: /Vista Ejecutiva/i }));
    await user.click(screen.getByRole("tab", { name: /Drift/i }));
    expect(await screen.findByText("-2")).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: /Paquetes SBOM/i }));
    expect(await screen.findByText("1:3.0.11-1deb12")).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Filtrar paquetes instalados/i), "open");

    // Empty snapshotId, malformed drift response, null delta, and non-ApiError fallbacks
    vi.spyOn(hostGridApi, "getSnapshotDrift")
      .mockResolvedValueOnce({} as never)
      .mockResolvedValueOnce({
        snapshot_id: "s-null",
        previous_snapshot_id: null,
        hardening_index_current: null,
        hardening_index_previous: null,
        hardening_index_delta: null,
        summary: {} as never,
        items: [],
      })
      .mockRejectedValueOnce(new Error("raw drift err"));
    vi.spyOn(hostGridApi, "listHostPackages").mockRejectedValueOnce(new Error("raw pkg err"));
    vi.spyOn(hostGridApi, "listSnapshotFindings").mockRejectedValueOnce(new Error("raw find err"));
    const { unmount } = render(
      <>
        <FindingsTab snapshotId="" />
        <FindingsTab snapshotId="s-err" />
        <DriftTab snapshotId="" />
        <DriftTab snapshotId="bad-shape" />
        <DriftTab snapshotId="s-null" />
        <DriftTab snapshotId="s-err" />
        <PackagesTab hostId="h-err" hostname="srv-err" latestSnapshotAt={null} />
      </>
    );
    await waitFor(() =>
      expect(screen.getAllByText(/Sin datos de drift disponibles/i).length).toBeGreaterThanOrEqual(2)
    );
    expect(await screen.findByText(/Error consultando drift del snapshot/i)).toBeInTheDocument();
    expect(await screen.findByText(/Error cargando paquetes SBOM/i)).toBeInTheDocument();
    expect(await screen.findByText(/Error cargando hallazgos del snapshot/i)).toBeInTheDocument();
    unmount();
  });

  it("covers HostDetailPage non-ApiError fallbacks, SARIF/HTML export, successful pagination/revocation, null snapshot/host fallback, and HostHeaderCard null hardening_index", async () => {
    setStoredToken("jwt-op");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u1",
      username: "op",
      email: "op@hostgrid.local",
      role: "operator",
      is_active: true,
    });
    vi.spyOn(hostGridApi, "getHost")
      .mockRejectedValueOnce(new Error("raw host err"))
      .mockResolvedValueOnce(null as never)
      .mockResolvedValueOnce({
        id: "h2",
        hostname: "srv-edge",
        machine_id_hash: "c".repeat(64),
        os_family: "debian",
        os_name: "Debian",
        os_version: "12",
        kernel_version: "6.1.0",
        arch: "amd64",
        init_system: "systemd",
        connectivity_mode: "lan",
        environment: "prod",
        eol_status: "supported",
        eol_date: null,
        repo_access_ok: true,
        gpg_verified: true,
        last_hardening_index: null,
        last_hardening_delta: null,
        last_lynis_version: null,
        critical_cves_count: 0,
        high_cves_count: 0,
        last_seen_at: null,
        capabilities: {},
        latest_snapshot_id: "s-sarif",
        latest_snapshot_at: null,
        total_snapshots: 60,
        has_active_credential: true,
      });
    vi.spyOn(hostGridApi, "listHostSnapshots")
      .mockResolvedValueOnce({ items: [], total: 0, limit: 50, offset: 0 })
      .mockResolvedValueOnce({ items: [], total: 0, limit: 50, offset: 0 })
      .mockResolvedValueOnce({
        items: [
          {
            id: "s-sarif",
            host_id: "h2",
            previous_snapshot_id: null,
            ingestion_source: "agent_pull",
            agent_version: "0.2.0",
            collected_at: "2026-12-04T20:00:00.000Z",
            ingested_at: "2026-12-04T20:00:01.000Z",
            hardening_index: null,
            lynis_version: null,
            tests_executed: 0,
            tests_skipped: 0,
            warnings_count: 0,
            suggestions_count: 0,
            critical_cves_count: 0,
            high_cves_count: 0,
            bundle_sha256: null,
          },
        ],
        total: 60,
        limit: 50,
        offset: 0,
      })
      .mockResolvedValueOnce({
        items: [],
        total: 60,
        limit: 50,
        offset: 50,
      })
      .mockRejectedValueOnce(new Error("raw snap page err"));
    vi.spyOn(hostGridApi, "listSnapshotFindings").mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "getSnapshotDrift").mockResolvedValue({
      snapshot_id: "s-sarif",
      previous_snapshot_id: null,
      hardening_index_current: null,
      hardening_index_previous: null,
      hardening_index_delta: null,
      summary: { new: 0, resolved: 0, persisted: 0 },
      items: [],
    });
    vi.spyOn(hostGridApi, "listHostPackages").mockResolvedValue({
      items: [],
      total: 0,
      limit: 50,
      offset: 0,
    });

    const user = userEvent.setup();
    const rErr = render(
      <MemoryRouter initialEntries={["/hosts/h-raw"]}>
        <AuthProvider>
          <Routes>
            <Route path="/hosts/:hostId" element={<HostDetailPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    );
    expect(await screen.findByText(/Error cargando detalle del servidor/i)).toBeInTheDocument();
    rErr.unmount();

    const rNull = render(
      <MemoryRouter initialEntries={["/hosts/h-null"]}>
        <AuthProvider>
          <Routes>
            <Route path="/hosts/:hostId" element={<HostDetailPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    );
    expect(await screen.findByText(/Servidor no encontrado/i)).toBeInTheDocument();
    rNull.unmount();

    const origCreate = URL.createObjectURL;
    const origRevoke = URL.revokeObjectURL;
    Object.defineProperty(URL, "createObjectURL", { configurable: true, value: vi.fn(() => "blob:ok") });
    Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: vi.fn() });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    vi.spyOn(hostGridApi, "exportHostReport")
      .mockResolvedValueOnce({ version: "2.1.0" })
      .mockRejectedValueOnce(new Error("raw json err"));
    vi.spyOn(hostGridApi, "exportHostTextReport").mockRejectedValueOnce(new Error("raw html err"));
    vi.spyOn(hostGridApi, "revokeHostCredential")
      .mockRejectedValueOnce(new Error("raw revoke err"))
      .mockResolvedValueOnce({
        host_id: "h2",
        hostname: "srv-edge",
        credential_revoked: true,
        revoked_at: "2026-12-04T21:00:00.000Z",
      });

    try {
      render(
        <MemoryRouter initialEntries={["/hosts/h2"]}>
          <AuthProvider>
            <Routes>
              <Route path="/hosts/:hostId" element={<HostDetailPage />} />
            </Routes>
          </AuthProvider>
        </MemoryRouter>
      );

      expect(await screen.findByText("srv-edge")).toBeInTheDocument();
      expect(screen.getByText(/Lynis N\/D/i)).toBeInTheDocument();

      // Snapshot pagination success then non-ApiError failure
      await user.click(screen.getByRole("button", { name: "Siguiente" }));
      const prevBtn = screen.getByRole("button", { name: "Anterior" });
      await waitFor(() => expect(prevBtn).not.toBeDisabled());
      await user.click(prevBtn);
      expect(await screen.findByText(/Error paginando snapshots/i)).toBeInTheDocument();

      // Export SARIF success + JSON non-ApiError + HTML non-ApiError
      await user.click(screen.getByRole("button", { name: /Exportar SARIF/i }));
      await user.click(screen.getByRole("button", { name: /Exportar JSON/i }));
      expect(await screen.findByText(/Error exportando reporte JSON/i)).toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: /Reporte Ejecutivo HTML/i }));
      expect(await screen.findByText(/Error exportando reporte HTML/i)).toBeInTheDocument();

      // Revoke credential non-ApiError then success
      await user.click(screen.getByRole("button", { name: /Revocar credencial/i }));
      await user.click(screen.getByRole("button", { name: /Confirmar revocación/i }));
      expect(await screen.findByText(/Error revocando credencial/i)).toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: /Confirmar revocación/i }));
      expect(await screen.findByText(/Credencial del agente en srv-edge revocada/i)).toBeInTheDocument();

      // PackagesTab empty hostId + AbortError path
      vi.spyOn(hostGridApi, "listHostPackages").mockRejectedValueOnce(
        new DOMException("Aborted", "AbortError")
      );
      render(
        <>
          <PackagesTab hostId="" hostname="empty" latestSnapshotAt={null} />
          <PackagesTab hostId="h-abort" hostname="aborted" latestSnapshotAt={null} />
        </>
      );
      fireEvent.change(screen.getAllByLabelText(/Filtrar paquetes instalados/i)[0]!, {
        target: { value: "ssl" },
      });
    } finally {
      Object.defineProperty(URL, "createObjectURL", { configurable: true, value: origCreate });
      Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: origRevoke });
    }
  });

  it("falls back to first snapshot item when host latest_snapshot_id is null", async () => {
    setStoredToken("jwt-op");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u1",
      username: "op",
      email: "op@hostgrid.local",
      role: "operator",
      is_active: true,
    });
    vi.spyOn(hostGridApi, "getHost").mockResolvedValueOnce({
      id: "h-fallback",
      hostname: "srv-fallback",
      machine_id_hash: "d".repeat(64),
      os_family: "debian",
      os_name: "Debian",
      os_version: "12",
      kernel_version: "6.1.0",
      arch: "amd64",
      init_system: "systemd",
      connectivity_mode: "lan",
      environment: "prod",
      eol_status: "supported",
      eol_date: null,
      repo_access_ok: true,
      gpg_verified: true,
      last_hardening_index: 70,
      last_hardening_delta: 0,
      last_lynis_version: "3.1.4",
      critical_cves_count: 0,
      high_cves_count: 0,
      last_seen_at: "2026-12-04T20:00:00.000Z",
      capabilities: {},
      latest_snapshot_id: null,
      latest_snapshot_at: null,
      total_snapshots: 1,
      has_active_credential: true,
    });
    vi.spyOn(hostGridApi, "listHostSnapshots").mockResolvedValueOnce({
      items: [
        {
          id: "s-fallback-1",
          host_id: "h-fallback",
          previous_snapshot_id: null,
          ingestion_source: "agent_pull",
          agent_version: "0.3.2",
          collected_at: "2026-12-04T20:00:00.000Z",
          ingested_at: "2026-12-04T20:00:01.000Z",
          hardening_index: 70,
          lynis_version: "3.1.4",
          tests_executed: 50,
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
    });
    vi.spyOn(hostGridApi, "listSnapshotFindings").mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "getSnapshotDrift").mockResolvedValue({
      snapshot_id: "s-fallback-1",
      previous_snapshot_id: null,
      hardening_index_current: 70,
      hardening_index_previous: null,
      hardening_index_delta: null,
      summary: { new: 0, resolved: 0, persisted: 0 },
      items: [],
    });
    vi.spyOn(hostGridApi, "listHostPackages").mockResolvedValue({
      items: [],
      total: 0,
      limit: 50,
      offset: 0,
    });

    render(
      <MemoryRouter initialEntries={["/hosts/h-fallback"]}>
        <AuthProvider>
          <Routes>
            <Route path="/hosts/:hostId" element={<HostDetailPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText("srv-fallback")).toBeInTheDocument();
    expect(screen.getByLabelText(/Snapshot:/i)).toHaveValue("s-fallback-1");
  });

  it("H-04: verifies single-fetch on FindingsTab filter/snapshot change from offset=25, DriftTab abort, and PackagesTab reset + abort on hostId switch", async () => {
    const user = userEvent.setup();
    const mkFinding = (id: string) => ({
      id,
      snapshot_id: "s1",
      host_id: "h1",
      fingerprint: "f".repeat(64),
      rule_id: "CVE-2026-1",
      source_tool: "cve_engine",
      category: "cve",
      severity: "high" as const,
      base_severity: "high" as const,
      confidence: "high",
      title: `Hallazgo ${id}`,
      description: "Desc",
      evidence: {},
      remediation: "Patch",
      reference_ids: [],
      contextual_score: 80,
      contextual_factors: [],
    });

    const findingsSpy = vi.spyOn(hostGridApi, "listSnapshotFindings").mockResolvedValue({
      items: [mkFinding("f1")],
      total: 40,
      limit: 25,
      offset: 0,
    });

    const { rerender, unmount: unmountFindings } = render(<FindingsTab snapshotId="s1" />);
    expect(await screen.findByText("Hallazgo f1")).toBeInTheDocument();
    expect(findingsSpy).toHaveBeenCalledTimes(1);

    // Go to page 2 (offset=25)
    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    await waitFor(() =>
      expect(findingsSpy).toHaveBeenLastCalledWith("s1", undefined, undefined, 25, 25, expect.any(AbortSignal))
    );
    expect(findingsSpy).toHaveBeenCalledTimes(2);

    // Change severity filter from offset=25 -> SINGLE fetch directly at offset=0 (no double-fetch!)
    findingsSpy.mockClear();
    await user.selectOptions(screen.getByLabelText(/Filtrar por severidad/i), "high");
    await waitFor(() => expect(findingsSpy).toHaveBeenCalledTimes(1));
    expect(findingsSpy).toHaveBeenCalledWith("s1", "high", undefined, 25, 0, expect.any(AbortSignal));

    // Move back to offset=25, then change category filter -> SINGLE fetch at offset=0
    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    await waitFor(() =>
      expect(findingsSpy).toHaveBeenLastCalledWith("s1", "high", undefined, 25, 25, expect.any(AbortSignal))
    );
    findingsSpy.mockClear();
    await user.selectOptions(screen.getByLabelText(/Filtrar por categoría/i), "cve");
    await waitFor(() => expect(findingsSpy).toHaveBeenCalledTimes(1));
    expect(findingsSpy).toHaveBeenCalledWith("s1", "high", "cve", 25, 0, expect.any(AbortSignal));

    // Move back to offset=25, then switch snapshotId prop -> SINGLE fetch at offset=0
    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    await waitFor(() =>
      expect(findingsSpy).toHaveBeenLastCalledWith("s1", "high", "cve", 25, 25, expect.any(AbortSignal))
    );
    findingsSpy.mockClear();
    rerender(<FindingsTab snapshotId="s2" />);
    await waitFor(() => expect(findingsSpy).toHaveBeenCalledTimes(1));
    expect(findingsSpy).toHaveBeenCalledWith("s2", "high", "cve", 25, 0, expect.any(AbortSignal));
    unmountFindings();

    // Abort in-flight FindingsTab & DriftTab requests cleanly on unmount
    let findSignal: AbortSignal | undefined;
    let driftSignal: AbortSignal | undefined;
    findingsSpy.mockImplementationOnce((_id, _s, _c, _l, _o, sig) => {
      findSignal = sig;
      return new Promise((_res, rej) => {
        sig?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
      });
    });
    vi.spyOn(hostGridApi, "getSnapshotDrift").mockImplementationOnce((_id, sig) => {
      driftSignal = sig;
      return new Promise((_res, rej) => {
        sig?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
      });
    });
    const rAbort = render(
      <>
        <FindingsTab snapshotId="s-abort" />
        <DriftTab snapshotId="s-abort" />
      </>
    );
    await waitFor(() => {
      expect(findSignal).toBeDefined();
      expect(driftSignal).toBeDefined();
    });
    rAbort.unmount();
    expect(findSignal?.aborted).toBe(true);
    expect(driftSignal?.aborted).toBe(true);

    // PackagesTab resets offset, searchInput, and debouncedSearch + aborts in-flight fetch on hostId switch
    const pkgSignals: AbortSignal[] = [];
    const pkgSpy = vi.spyOn(hostGridApi, "listHostPackages").mockImplementation((_h, _s, _l, offset, sig) => {
      if (sig) pkgSignals.push(sig);
      return Promise.resolve({
        items: [
          {
            package_manager: "dpkg",
            name: offset === 50 ? "zlib1g" : "openssl",
            source_package: "openssl-src",
            epoch: null,
            version: "3.0.11",
            release: null,
            arch: "amd64",
          },
        ],
        total: 80,
        limit: 50,
        offset: offset ?? 0,
      });
    });

    const rPkg = render(
      <PackagesTab hostId="h1" hostname="srv-1" latestSnapshotAt="2026-12-29T00:00:00Z" />
    );
    expect(await screen.findByText("openssl")).toBeInTheDocument();

    // Type search & paginate to offset=50
    const searchBox = screen.getByLabelText(/Filtrar paquetes instalados/i);
    await user.type(searchBox, "open");
    await waitFor(() =>
      expect(pkgSpy).toHaveBeenLastCalledWith("h1", "open", 50, 0, expect.any(AbortSignal))
    );
    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    await waitFor(() =>
      expect(pkgSpy).toHaveBeenLastCalledWith("h1", "open", 50, 50, expect.any(AbortSignal))
    );

    // Switch hostId to h2 -> searchInput cleared immediately and single fetch at offset=0 without search
    pkgSpy.mockClear();
    rPkg.rerender(
      <PackagesTab hostId="h2" hostname="srv-2" latestSnapshotAt="2026-12-29T00:00:00Z" />
    );
    expect(searchBox).toHaveValue("");
    await waitFor(() =>
      expect(pkgSpy).toHaveBeenCalledWith("h2", undefined, 50, 0, expect.any(AbortSignal))
    );
    expect(pkgSpy).toHaveBeenCalledTimes(1);
    expect(pkgSignals.at(-2)?.aborted).toBe(true);
    rPkg.unmount();
  });

  it("H-04: lazy-loads tabs on HostDetailPage, syncs snapshot pagination <select> with snapshotsLoading, aborts on hostId switch, and supports manual refresh", async () => {
    setStoredToken("jwt-op-h04");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u1",
      username: "op",
      email: "op@hostgrid.local",
      role: "operator",
      is_active: true,
    });
    const mkHost = (id: string, hostname: string, latestSnap: string) => ({
      id,
      hostname,
      machine_id_hash: "a".repeat(64),
      os_family: "debian",
      os_name: "Debian",
      os_version: "12",
      kernel_version: "6.1.0",
      arch: "amd64",
      init_system: "systemd",
      connectivity_mode: "lan" as const,
      environment: "prod",
      eol_status: "supported" as const,
      eol_date: null,
      repo_access_ok: true,
      gpg_verified: true,
      last_hardening_index: 82,
      last_hardening_delta: 2,
      last_lynis_version: "3.1.4",
      critical_cves_count: 0,
      high_cves_count: 0,
      last_seen_at: "2026-12-29T20:00:00.000Z",
      capabilities: {},
      latest_snapshot_id: latestSnap,
      latest_snapshot_at: "2026-12-29T20:00:00.000Z",
      total_snapshots: 60,
      has_active_credential: true,
    });
    const mkSnap = (id: string, hostId: string) => ({
      id,
      host_id: hostId,
      previous_snapshot_id: null,
      ingestion_source: "agent_pull",
      agent_version: "0.3.2",
      collected_at: "2026-12-29T20:00:00.000Z",
      ingested_at: "2026-12-29T20:00:01.000Z",
      hardening_index: 82,
      lynis_version: "3.1.4",
      tests_executed: 100,
      tests_skipped: 0,
      warnings_count: 0,
      suggestions_count: 0,
      critical_cves_count: 0,
      high_cves_count: 0,
      bundle_sha256: null,
    });

    const getHostSignals: AbortSignal[] = [];
    const getHostSpy = vi.spyOn(hostGridApi, "getHost").mockImplementation((id, sig) => {
      if (sig) getHostSignals.push(sig);
      if (id === "h-slow") {
        return new Promise((_res, rej) => {
          sig?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
        });
      }
      return Promise.resolve(mkHost(id, `srv-${id}`, `snap-${id}-1`));
    });

    let resolveSnapPage2!: (val: { items: ReturnType<typeof mkSnap>[]; total: number; limit: number; offset: number }) => void;
    let snapPageAbortSignal: AbortSignal | undefined;
    const listSnapSpy = vi
      .spyOn(hostGridApi, "listHostSnapshots")
      // 1. Initial load for h1
      .mockResolvedValueOnce({ items: [mkSnap("snap-h1-1", "h1")], total: 60, limit: 50, offset: 0 })
      // 2. Paginate to page 2 (deferred so we assert snapshotsLoading disables pagination buttons)
      .mockImplementationOnce(
        (_id, _lim, _off, sig) =>
          new Promise((res, rej) => {
            resolveSnapPage2 = res;
            sig?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
          })
      )
      // 3. Paginate back to page 1 containing snap-h1-51 (tests prev-still-present branch)
      .mockResolvedValueOnce({ items: [mkSnap("snap-h1-51", "h1")], total: 60, limit: 50, offset: 0 })
      // 4. Manual refresh on h1
      .mockResolvedValueOnce({ items: [mkSnap("snap-h1-1", "h1")], total: 60, limit: 50, offset: 0 })
      // 5. Pending snapshot pagination that gets aborted on hostId switch
      .mockImplementationOnce((_id, _lim, _off, sig) => {
        snapPageAbortSignal = sig;
        return new Promise((_res, rej) => {
          sig?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
        });
      })
      // 6. Switch live to h2
      .mockResolvedValueOnce({ items: [mkSnap("snap-h2-1", "h2")], total: 1, limit: 50, offset: 0 })
      // 7. Separate h-slow mount aborted on unmount
      .mockImplementationOnce(
        (_id, _lim, _off, sig) =>
          new Promise((_res, rej) => {
            sig?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
          })
      );

    const findingsSpy = vi.spyOn(hostGridApi, "listSnapshotFindings").mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
    });
    const driftSpy = vi.spyOn(hostGridApi, "getSnapshotDrift").mockResolvedValue({
      snapshot_id: "snap-h1-1",
      previous_snapshot_id: null,
      hardening_index_current: 82,
      hardening_index_previous: null,
      hardening_index_delta: null,
      summary: { new: 0, resolved: 0, persisted: 0 },
      items: [],
    });
    const pkgSpy = vi.spyOn(hostGridApi, "listHostPackages").mockResolvedValue({
      items: [],
      total: 0,
      limit: 50,
      offset: 0,
    });

    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={["/hosts/h1"]}>
        <AuthProvider>
          <Routes>
            <Route
              path="/hosts/:hostId"
              element={
                <>
                  <HostDetailPage />
                  <Link to="/hosts/h2">Cambiar a h2</Link>
                </>
              }
            />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    );

    // 1. Initial render on overview tab must NOT fire hidden Findings, Drift, or Packages fetches
    expect(await screen.findByText("srv-h1")).toBeInTheDocument();
    expect(findingsSpy).not.toHaveBeenCalled();
    expect(driftSpy).not.toHaveBeenCalled();
    expect(pkgSpy).not.toHaveBeenCalled();

    // 2. Snapshot pagination disables buttons while loading & syncs selectedSnapshotId to page 2 item
    const nextSnapBtn = screen.getByRole("button", { name: "Siguiente" });
    await user.click(nextSnapBtn);
    expect(nextSnapBtn).toBeDisabled();
    resolveSnapPage2({ items: [mkSnap("snap-h1-51", "h1")], total: 60, limit: 50, offset: 50 });
    await waitFor(() => expect(screen.getByLabelText(/Snapshot:/i)).toHaveValue("snap-h1-51"));

    // Paginate back when snap-h1-51 is still present -> keeps snap-h1-51 selected
    await user.click(screen.getByRole("button", { name: "Anterior" }));
    await waitFor(() => expect(listSnapSpy).toHaveBeenCalledTimes(3));
    expect(screen.getByLabelText(/Snapshot:/i)).toHaveValue("snap-h1-51");

    // 3. Open Findings tab lazily -> fires Findings API only now
    await user.click(screen.getByRole("tab", { name: /Hallazgos/i }));
    await waitFor(() => expect(findingsSpy).toHaveBeenCalledTimes(1));
    expect(driftSpy).not.toHaveBeenCalled();
    expect(pkgSpy).not.toHaveBeenCalled();

    // 4. Manual refresh button triggers fresh host + snapshot + visited tab fetch
    await user.click(screen.getByRole("button", { name: /Actualizar/i }));
    await waitFor(() => expect(getHostSpy).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(findingsSpy).toHaveBeenCalledTimes(2));

    // 5. Start pending snapshot pagination then switch live hostId from h1 -> h2 (hits hostChanged + aborts pending snapshot page)
    await user.click(screen.getByRole("tab", { name: /Capacidades/i }));
    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    await waitFor(() => expect(snapPageAbortSignal).toBeDefined());
    await user.click(screen.getByRole("link", { name: "Cambiar a h2" }));
    expect(snapPageAbortSignal?.aborted).toBe(true);
    expect(await screen.findByText("srv-h2")).toBeInTheDocument();
    expect(screen.getByLabelText(/Snapshot:/i)).toHaveValue("snap-h2-1");

    // 6. Unmounting while getHost is pending aborts its AbortController cleanly
    const rSwitch = render(
      <MemoryRouter initialEntries={["/hosts/h-slow"]}>
        <AuthProvider>
          <Routes>
            <Route path="/hosts/:hostId" element={<HostDetailPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    );
    await waitFor(() => expect(getHostSignals.length).toBeGreaterThanOrEqual(4));
    rSwitch.unmount();
    expect(getHostSignals.at(-1)?.aborted).toBe(true);
  });
});
