// SPDX-License-Identifier: GPL-3.0-only

import { fireEvent, render, screen, waitFor } from "@testing-library/react";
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

  it("exercises all fleet filters, edit/delete error paths, and null avg_hardening_index KPI", async () => {
    setStoredToken("jwt-adm");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-adm",
      username: "adm",
      email: "adm@hostgrid.local",
      role: "admin",
      is_active: true,
    });
    const hostItem = {
      id: "h-2",
      hostname: "srv-edit-01",
      os_family: "debian",
      os_name: "Debian",
      os_version: "12",
      kernel_version: "6.1.0",
      arch: "amd64",
      init_system: "systemd",
      connectivity_mode: "lan" as const,
      environment: "prod" as const,
      eol_status: "eol" as const,
      eol_date: null,
      repo_access_ok: false,
      gpg_verified: true,
      last_hardening_index: null,
      last_hardening_delta: 0,
      last_lynis_version: null,
      critical_cves_count: 2,
      high_cves_count: 1,
      last_seen_at: "2026-12-04T20:00:00.000Z",
    };
    const listHostsSpy = vi.spyOn(hostGridApi, "listHosts").mockResolvedValue({
      items: [hostItem],
      total: 1,
      limit: 25,
      offset: 0,
      summary: {
        total_hosts: 1,
        eol_hosts: 1,
        total_critical_cves: 2,
        avg_hardening_index: null,
      },
    });
    vi.spyOn(hostGridApi, "updateHost").mockRejectedValueOnce(new ApiError(409, "Hostname duplicado"));
    vi.spyOn(hostGridApi, "deleteHost").mockRejectedValueOnce(new ApiError(500, "No se pudo eliminar"));

    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <AuthProvider>
          <FleetPage />
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText("srv-edit-01")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText(/Estado EOL/i), "eol");
    await user.selectOptions(screen.getByLabelText(/Conectividad/i, { selector: "#flt-mode" }), "lan");
    await user.selectOptions(screen.getByLabelText(/Acceso a repositorios/i), "false");
    await user.type(screen.getByLabelText(/Buscar hostname/i), "srv");
    await waitFor(() =>
      expect(listHostsSpy).toHaveBeenCalledWith(
        expect.objectContaining({ search: "srv" }),
        expect.anything()
      )
    );

    // Edit error & cancel
    await user.click(await screen.findByRole("button", { name: /Editar srv-edit-01/i }));
    await user.selectOptions(screen.getByLabelText(/Entorno/i), "dmz");
    await user.selectOptions(screen.getByLabelText(/^Conectividad$/i, { selector: "#edit-host-mode" }), "relay");
    await user.click(screen.getByRole("button", { name: /Guardar cambios/i }));
    expect(await screen.findByText(/Hostname duplicado/i)).toBeInTheDocument();
    await user.click(screen.getAllByRole("button", { name: /Cancelar/i })[0]!);

    // Delete error
    await user.click(await screen.findByRole("button", { name: /Eliminar srv-edit-01/i }));
    await user.click(screen.getByRole("button", { name: /Confirmar eliminación/i }));
    expect(await screen.findByText(/No se pudo eliminar/i)).toBeInTheDocument();

    // Edit whitespace-only hostname validation, non-ApiError update/delete/list, and AbortError ignore
    await user.click(screen.getByRole("button", { name: /Editar srv-edit-01/i }));
    const hostInput = screen.getByLabelText(/Hostname del servidor/i);
    await user.clear(hostInput);
    await user.type(hostInput, "   ");
    fireEvent.submit(hostInput.closest("form")!);
    expect(await screen.findByText(/El hostname no puede estar vacío/i)).toBeInTheDocument();

    await user.clear(hostInput);
    await user.type(hostInput, "srv-edit-02");
    vi.spyOn(hostGridApi, "updateHost").mockRejectedValueOnce(new Error("raw update err"));
    await user.click(screen.getByRole("button", { name: /Guardar cambios/i }));
    expect(await screen.findByText(/Error actualizando servidor/i)).toBeInTheDocument();
    await user.click(screen.getAllByRole("button", { name: /Cancelar/i })[0]!);

    vi.spyOn(hostGridApi, "deleteHost").mockRejectedValueOnce(new Error("raw delete err"));
    await user.click(screen.getByRole("button", { name: /Eliminar srv-edit-01/i }));
    await user.click(screen.getByRole("button", { name: /Confirmar eliminación/i }));
    expect(await screen.findByText(/Error eliminando servidor/i)).toBeInTheDocument();

    listHostsSpy
      .mockRejectedValueOnce(new DOMException("Aborted", "AbortError"))
      .mockRejectedValueOnce(new Error("raw fleet err"));
    await user.click(screen.getByRole("button", { name: /Actualizar/i }));
    await user.click(screen.getByRole("button", { name: /Actualizar/i }));
    expect(await screen.findByText(/Error cargando flota de servidores/i)).toBeInTheDocument();
  });
});
