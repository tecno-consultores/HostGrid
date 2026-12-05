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
});
