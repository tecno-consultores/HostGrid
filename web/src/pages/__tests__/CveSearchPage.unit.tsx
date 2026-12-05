// SPDX-License-Identifier: GPL-3.0-only

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, hostGridApi, setStoredToken } from "../../api/client";
import { AuthProvider } from "../../context/AuthContext";
import { CveSearchPage } from "../CveSearchPage";

describe("CveSearchPage", () => {
  afterEach(() => {
    setStoredToken(null);
    vi.restoreAllMocks();
  });

  it("handles empty CVE results, fleet rescan, EOL filter + reevaluate, and error alerts", async () => {
    setStoredToken("jwt-admin");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-admin",
      username: "admin",
      email: "admin@hostgrid.local",
      role: "admin",
      is_active: true,
    });
    vi.spyOn(hostGridApi, "searchCves")
      .mockResolvedValueOnce({ query: "unknown-pkg", total: 0, items: [] })
      .mockRejectedValueOnce(new ApiError(500, "Error de búsqueda CVE"));
    vi.spyOn(hostGridApi, "rescanFleetCves").mockResolvedValue({
      hosts_rescanned: 3,
      total_cve_matches: 5,
      critical_matches: 1,
      high_matches: 2,
    });
    vi.spyOn(hostGridApi, "listEolCatalog").mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "reevaluateFleetEol").mockResolvedValue({
      hosts_reevaluated: 3,
      eol_hosts_count: 1,
      approaching_eol_count: 1,
    });

    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <AuthProvider>
          <CveSearchPage />
        </AuthProvider>
      </MemoryRouter>
    );

    const searchInput = await screen.findByPlaceholderText(/CVE-2024-6387/i);
    await user.type(searchInput, "unknown-pkg");
    await user.click(screen.getByRole("button", { name: /Buscar en flota/i }));
    expect(await screen.findByText(/Ningún servidor afectado/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Buscar en flota/i }));
    expect(await screen.findByText(/Error de búsqueda CVE/i)).toBeInTheDocument();

    await user.click(screen.getByText(/Sincronización Offline de Feeds CVE/i));
    await user.click(screen.getByRole("button", { name: /Re-escanear Flota/i }));
    expect(await screen.findByText(/Re-escaneo offline completado: 3 servidores/i)).toBeInTheDocument();

    await user.click(screen.getByText(/Catálogo EOL Offline de Distribuciones Linux/i));
    await user.selectOptions(screen.getByLabelText(/Filtrar por familia/i), "other");
    await user.click(screen.getByRole("button", { name: /Re-evaluar EOL de Flota/i }));
    await waitFor(() =>
      expect(screen.getByText(/Re-evaluación EOL completada: 3 servidores/i)).toBeInTheDocument()
    );
  });
});
