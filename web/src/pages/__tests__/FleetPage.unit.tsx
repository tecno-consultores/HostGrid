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

  it("M-06/M-07/M-08: steps back to page 1 on last-item delete (and defensive empty page), uses h2 modal headings, focuses Cancel on delete, and cleans state on Escape close", async () => {
    setStoredToken("jwt-adm-p2");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-adm",
      username: "adm",
      email: "adm@hostgrid.local",
      role: "admin",
      is_active: true,
    });
    const mkHost = (id: string, hostname: string) => ({
      id,
      hostname,
      os_family: "debian",
      os_name: "Debian",
      os_version: "12",
      kernel_version: "6.1.0",
      arch: "amd64",
      init_system: "systemd",
      connectivity_mode: "lan" as const,
      environment: "prod" as const,
      eol_status: "supported" as const,
      eol_date: null,
      repo_access_ok: true,
      gpg_verified: true,
      last_hardening_index: 80,
      last_hardening_delta: 0,
      last_lynis_version: "3.1.4",
      critical_cves_count: 0,
      high_cves_count: 0,
      last_seen_at: "2026-12-29T20:00:00.000Z",
    });

    const page1Host = mkHost("h-p1", "srv-page1");
    const page2Host = mkHost("h-p2", "srv-page2-last");

    const listSpy = vi
      .spyOn(hostGridApi, "listHosts")
      // Initial page 1 (26 total)
      .mockResolvedValueOnce({ items: [page1Host], total: 26, limit: 25, offset: 0 })
      // Navigate to page 2 (offset=25, single last item)
      .mockResolvedValueOnce({ items: [page2Host], total: 26, limit: 25, offset: 25 })
      // After deleting last item on page 2 -> steps back automatically to offset=0
      .mockResolvedValueOnce({ items: [page1Host], total: 25, limit: 25, offset: 0 })
      // Defensive step-back: page 2 unexpectedly returns empty with total>0
      .mockResolvedValueOnce({ items: [page1Host], total: 26, limit: 25, offset: 0 })
      .mockResolvedValueOnce({ items: [], total: 25, limit: 25, offset: 25 })
      .mockResolvedValueOnce({ items: [page1Host], total: 25, limit: 25, offset: 0 });
    vi.spyOn(hostGridApi, "deleteHost").mockResolvedValueOnce(undefined);

    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <AuthProvider>
          <FleetPage />
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText("srv-page1")).toBeInTheDocument();
    expect(document.querySelectorAll("h1")).toHaveLength(1);
    expect(document.querySelectorAll("dialog h2")).toHaveLength(2);

    // Edit dialog native close event cleans editTarget & editError
    await user.click(screen.getByRole("button", { name: /Editar srv-page1/i }));
    const editDialog = document.querySelector('dialog[aria-labelledby="edit-host-title"]') as HTMLDialogElement;
    expect(document.activeElement).toBe(screen.getByLabelText(/Hostname del servidor/i));
    fireEvent(editDialog, new Event("close"));
    expect(editDialog.textContent).not.toContain("srv-page1");

    // Go to page 2 (offset 25)
    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    expect(await screen.findByText("srv-page2-last")).toBeInTheDocument();

    // Open Delete dialog -> focus lands on Cancel button; native close clears target
    await user.click(screen.getByRole("button", { name: /Eliminar srv-page2-last/i }));
    const deleteDialog = document.querySelector('dialog[aria-labelledby="delete-host-title"]') as HTMLDialogElement;
    const cancelBtn = deleteDialog.querySelector('button[data-autofocus]') as HTMLButtonElement;
    expect(document.activeElement).toBe(cancelBtn);
    fireEvent(deleteDialog, new Event("close"));
    expect(deleteDialog.textContent).not.toContain("srv-page2-last");

    // Re-open Delete and confirm -> steps back cleanly to offset 0 (page 1)
    await user.click(screen.getByRole("button", { name: /Eliminar srv-page2-last/i }));
    await user.click(screen.getByRole("button", { name: /Confirmar eliminación/i }));
    expect(await screen.findByText("srv-page1")).toBeInTheDocument();
    expect(listSpy).toHaveBeenNthCalledWith(3, expect.anything(), expect.objectContaining({ offset: 0 }));

    // Defensive empty-page step-back: refresh gets total=26 -> click Siguiente -> empty page 2 with total=25 -> steps back to offset=0
    await user.click(screen.getByRole("button", { name: /Actualizar/i }));
    await waitFor(() => expect(listSpy).toHaveBeenCalledTimes(4));
    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    await waitFor(() =>
      expect(listSpy).toHaveBeenNthCalledWith(6, expect.anything(), expect.objectContaining({ offset: 0 }))
    );
  });
});
