// SPDX-License-Identifier: GPL-3.0-only

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, hostGridApi, setStoredToken } from "../../api/client";
import { AuthProvider } from "../../context/AuthContext";
import { FleetPage } from "../FleetPage";

describe("FleetPage", () => {
  afterEach(() => {
    setStoredToken(null);
    vi.restoreAllMocks();
  });

  it("handles empty state, filter interactions, GPG warning badge, and API error alert", async () => {
    setStoredToken("jwt-op");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u1",
      username: "op",
      email: "op@hostgrid.local",
      role: "operator",
      is_active: true,
    });
    const listSpy = vi
      .spyOn(hostGridApi, "listHosts")
      .mockResolvedValueOnce({
        items: [
          {
            id: "h1",
            hostname: "srv-suse-01",
            os_family: "suse",
            os_name: "SLES",
            os_version: "15",
            kernel_version: "5.14.0",
            arch: "amd64",
            init_system: "systemd",
            connectivity_mode: "relay",
            environment: "dmz",
            eol_status: "supported",
            eol_date: null,
            repo_access_ok: true,
            gpg_verified: false,
            last_hardening_index: 68,
            last_hardening_delta: -3,
            last_lynis_version: "3.1.4",
            critical_cves_count: 0,
            high_cves_count: 1,
            last_seen_at: null,
          },
        ],
        total: 1,
        limit: 25,
        offset: 0,
      })
      .mockResolvedValueOnce({ items: [], total: 0, limit: 25, offset: 0 })
      .mockRejectedValueOnce(new ApiError(500, "Error interno de flota"));

    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <AuthProvider>
          <FleetPage />
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText("srv-suse-01")).toBeInTheDocument();
    expect(screen.getByText("GPG sin verificar")).toBeInTheDocument();
    expect(screen.getByText("-3 ▼")).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText(/Distribución/i), "other");
    expect(await screen.findByText(/No se encontraron servidores/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Actualizar/i }));
    expect(await screen.findByText(/Error interno de flota/i)).toBeInTheDocument();
    await waitFor(() => expect(listSpy).toHaveBeenCalledTimes(3));
  });
});
