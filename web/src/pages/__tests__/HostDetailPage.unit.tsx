// SPDX-License-Identifier: GPL-3.0-only

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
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
});
