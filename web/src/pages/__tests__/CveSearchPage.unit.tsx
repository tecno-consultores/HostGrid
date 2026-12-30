// SPDX-License-Identifier: GPL-3.0-only

import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, hostGridApi, setStoredToken } from "../../api/client";
import { AuthProvider } from "../../context/AuthContext";
import { CveSearchPage } from "../CveSearchPage";

describe("CveSearchPage", () => {
  afterEach(() => {
    vi.useRealTimers();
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

    // Exercise feed import error + oval/trivy formats + EOL import success & error
    vi.spyOn(hostGridApi, "importCveFeed").mockRejectedValueOnce(new ApiError(400, "Feed OVAL malformado"));
    vi.spyOn(hostGridApi, "importEolCatalog")
      .mockResolvedValueOnce({
        upserted: 1,
        hosts_reevaluated: 2,
        eol_hosts_count: 0,
        approaching_eol_count: 1,
      })
      .mockRejectedValueOnce(new ApiError(422, "Catálogo EOL inválido"));

    await user.selectOptions(screen.getByLabelText(/Formato del feed offline/i), "oval");
    const feedBox = screen.getByLabelText(/Contenido exportado \(JSON o XML\)/i);
    await user.click(feedBox);
    await user.paste("<oval_definitions/>");
    await user.click(screen.getByRole("button", { name: /Importar Feed Offline/i }));
    expect(await screen.findByText(/Feed OVAL malformado/i)).toBeInTheDocument();

    const eolBox = screen.getByLabelText(/Importar \/ actualizar catálogo EOL offline/i);
    await user.click(eolBox);
    await user.paste("not-json");
    await user.click(screen.getByRole("button", { name: /Importar Catálogo EOL/i }));
    await waitFor(() =>
      expect(screen.getAllByRole("alert").some((el) => /JSON|inválido|Error/i.test(el.textContent ?? ""))).toBe(true)
    );

    await user.clear(eolBox);
    await user.click(eolBox);
    await user.paste('{"entries":[{"os_family":"suse","os_version":"15","standard_eol_date":"2028-07-31"}]}');
    await user.click(screen.getByRole("button", { name: /Importar Catálogo EOL/i }));
    expect(await screen.findByText(/Catálogo EOL actualizado/i)).toBeInTheDocument();

    await user.click(eolBox);
    await user.paste('{"entries":[{"os_family":"suse","os_version":"15","standard_eol_date":"2028-07-31"}]}');
    await user.click(screen.getByRole("button", { name: /Importar Catálogo EOL/i }));
    expect(await screen.findByText(/Catálogo EOL inválido/i)).toBeInTheDocument();

    // Exercise remaining checkbox, ecosystem input, and rescan/reevaluate/eol list error branches
    await user.type(screen.getByLabelText(/Ecosistema por defecto/i), "Debian:12");
    await user.click(screen.getByLabelText(/Re-evaluar automáticamente los últimos snapshots/i));
    await user.click(screen.getByLabelText(/Re-evaluar automáticamente el estado EOL/i));
    vi.spyOn(hostGridApi, "rescanFleetCves").mockRejectedValueOnce(new Error("rescan err"));
    await user.click(screen.getByRole("button", { name: /Re-escanear Flota/i }));
    expect(await screen.findByText(/Error re-evaluando flota contra catálogo CVE/i)).toBeInTheDocument();
    vi.spyOn(hostGridApi, "reevaluateFleetEol").mockRejectedValueOnce(new Error("eol err"));
    await user.click(screen.getByRole("button", { name: /Re-evaluar EOL de Flota/i }));
    expect(await screen.findByText(/Error re-evaluando estado EOL de la flota/i)).toBeInTheDocument();
    vi.spyOn(hostGridApi, "listEolCatalog").mockRejectedValueOnce(new Error("eol list err"));
    await user.selectOptions(screen.getByLabelText(/Filtrar por familia/i), "debian");
    expect(await screen.findByText(/Error cargando catálogo EOL/i)).toBeInTheDocument();
    vi.spyOn(hostGridApi, "searchCves").mockResolvedValueOnce({
      query: "openssl",
      total: 1,
      items: [
        {
          host_id: "h1",
          hostname: "srv-internal",
          os: "Debian 12",
          eol_status: "supported",
          cve_id: null,
          package_name: "openssl",
          installed_version: "3.0.11",
          fixed_version: null,
          effective_severity: "low",
          exposed_network: false,
          exposed_ports: [],
          last_snapshot_at: "2026-12-04T20:00:00.000Z",
        },
      ],
    });
    await user.click(screen.getByRole("button", { name: /Buscar en flota/i }));
    expect(await screen.findByText(/Interno \/ No expuesto/i)).toBeInTheDocument();

    // Empty EOL entries validation + empty normalized advisories validation + non-ApiError fallbacks
    await user.clear(eolBox);
    await user.click(eolBox);
    await user.paste('{"entries":[]}');
    await user.click(screen.getByRole("button", { name: /Importar Catálogo EOL/i }));
    expect(await screen.findByText(/arreglo de entradas EOL/i)).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText(/Formato del feed offline/i), "normalized");
    await user.clear(feedBox);
    await user.click(feedBox);
    await user.paste('{"advisories":[]}');
    await user.click(screen.getByRole("button", { name: /Importar Feed Offline/i }));
    expect(await screen.findByText(/arreglo de advisories/i)).toBeInTheDocument();

    vi.spyOn(hostGridApi, "searchCves").mockRejectedValueOnce(new Error("net err"));
    await user.click(screen.getByRole("button", { name: /Buscar en flota/i }));
    expect(await screen.findByText(/Error realizando búsqueda inversa/i)).toBeInTheDocument();

    vi.spyOn(hostGridApi, "syncCveAdvisories").mockRejectedValueOnce(new Error("sync err"));
    await user.clear(feedBox);
    await user.click(feedBox);
    await user.paste('[{"cve_id":"CVE-2026-1","ecosystem":"Debian:12","package_name":"openssl"}]');
    await user.click(screen.getByRole("button", { name: /Importar Feed Offline/i }));
    expect(await screen.findByText(/Error importando feed CVE offline/i)).toBeInTheDocument();

    // Async background rescan job enqueue, manual status refresh, and error paths
    vi.spyOn(hostGridApi, "rescanFleetCvesAsync")
      .mockResolvedValueOnce({
        id: "job-12345678-aaaa",
        job_type: "cve.rescan_fleet",
        status: "pending",
        progress_current: 0,
        progress_total: 4,
        attempts: 0,
        max_attempts: 3,
        result: null,
        error_detail: null,
        created_at: "2026-12-21T18:00:00Z",
        updated_at: "2026-12-21T18:00:00Z",
        finished_at: null,
      })
      .mockRejectedValueOnce(new ApiError(500, "Cola de jobs llena"));
    vi.spyOn(hostGridApi, "getOpsJob")
      .mockResolvedValueOnce({
        id: "job-12345678-aaaa",
        job_type: "cve.rescan_fleet",
        status: "completed",
        progress_current: 4,
        progress_total: 4,
        attempts: 1,
        max_attempts: 3,
        result: { hosts_rescanned: 4 },
        error_detail: null,
        created_at: "2026-12-21T18:00:00Z",
        updated_at: "2026-12-21T18:00:05Z",
        finished_at: "2026-12-21T18:00:05Z",
      })
      .mockRejectedValueOnce(new Error("poll err"));

    await user.click(screen.getByRole("button", { name: /Re-escanear en 2º plano/i }));
    expect(await screen.findByText(/Trabajo asíncrono/i)).toBeInTheDocument();
    vi.spyOn(hostGridApi, "rescanFleetCvesAsync").mockResolvedValueOnce({
      id: "job-poll-1111",
      job_type: "cve.rescan_fleet",
      status: "running",
      progress_current: 1,
      progress_total: 4,
      attempts: 1,
      max_attempts: 3,
      result: null,
      error_detail: "reintentando lote",
      created_at: "2026-12-21T18:00:00Z",
      updated_at: "2026-12-21T18:00:01Z",
      finished_at: null,
    });
    await user.click(screen.getByRole("button", { name: /Refrescar estado/i }));
    expect(await screen.findByText(/completed/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Refrescar estado/i }));
    expect(
      await screen.findByText(/Error consultando estado del trabajo en 2º plano/i)
    ).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Re-escanear en 2º plano/i }));
    expect(await screen.findByText(/reintentando lote/i)).toBeInTheDocument();
    vi.spyOn(hostGridApi, "rescanFleetCvesAsync").mockRejectedValueOnce(
      new ApiError(500, "Cola de jobs llena")
    );
    await user.click(screen.getByRole("button", { name: /Re-escanear en 2º plano/i }));
    expect(await screen.findByText(/Cola de jobs llena/i)).toBeInTheDocument();

    // Cover remaining ApiError/non-ApiError branches, empty form guards, null EOL fields, and exposed without port list
    const searchForm = screen.getByRole("button", { name: /Buscar en flota/i }).closest("form")!;
    await user.clear(searchInput);
    fireEvent.submit(searchForm);

    await user.clear(feedBox);
    fireEvent.submit(screen.getByRole("button", { name: /Importar Feed Offline/i }).closest("form")!);

    await user.clear(eolBox);
    fireEvent.submit(screen.getByRole("button", { name: /Importar Catálogo EOL/i }).closest("form")!);

    vi.spyOn(hostGridApi, "listEolCatalog")
      .mockRejectedValueOnce(new ApiError(500, "EOL API fail"))
      .mockResolvedValueOnce({
        items: [
          {
            id: "eol-null",
            os_family: "alpine",
            os_version: "3.19",
            codename: null,
            release_date: null,
            standard_eol_date: "2025-11-01",
            extended_eol_date: null,
            notes: null,
            computed_status: "eol",
          },
        ],
        total: 1,
        limit: 25,
        offset: 0,
      });
    await user.selectOptions(screen.getByLabelText(/Filtrar por familia/i), "alpine");
    expect(await screen.findByText(/EOL API fail/i)).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText(/Filtrar por familia/i), "ubuntu");
    expect(await screen.findByText(/alpine 3\.19/i)).toBeInTheDocument();

    vi.spyOn(hostGridApi, "reevaluateFleetEol").mockRejectedValueOnce(new ApiError(500, "Reeval EOL API"));
    await user.click(screen.getByRole("button", { name: /Re-evaluar EOL de Flota/i }));
    expect(await screen.findByText(/Reeval EOL API/i)).toBeInTheDocument();

    vi.spyOn(hostGridApi, "rescanFleetCves").mockRejectedValueOnce(new ApiError(500, "Rescan API fail"));
    await user.click(screen.getByRole("button", { name: /Re-escanear Flota/i }));
    expect(await screen.findByText(/Rescan API fail/i)).toBeInTheDocument();

    vi.spyOn(hostGridApi, "rescanFleetCvesAsync").mockRejectedValueOnce(new Error("raw async err"));
    await user.click(screen.getByRole("button", { name: /Re-escanear en 2º plano/i }));
    expect(await screen.findByText(/Error encolando re-escaneo asíncrono/i)).toBeInTheDocument();

    vi.spyOn(hostGridApi, "getOpsJob").mockRejectedValueOnce(new ApiError(500, "Job API fail"));
    await user.click(screen.getByRole("button", { name: /Refrescar estado/i }));
    expect(await screen.findByText(/Job API fail/i)).toBeInTheDocument();

    vi.spyOn(hostGridApi, "searchCves").mockResolvedValueOnce({
      query: "CVE-2026-9",
      total: 1,
      items: [
        {
          host_id: "h9",
          hostname: "srv-exposed",
          os: "Debian 12",
          eol_status: "supported",
          cve_id: "CVE-2026-9",
          package_name: "curl",
          installed_version: "7.88.1",
          fixed_version: "7.88.2",
          effective_severity: "critical",
          exposed_network: true,
          exposed_ports: [],
          last_snapshot_at: "2026-12-04T20:00:00.000Z",
        },
      ],
    });
    await user.type(searchInput, "CVE-2026-9");
    await user.click(screen.getByRole("button", { name: /Buscar en flota/i }));
    expect(await screen.findByText(/▲ Expuesto/i)).toBeInTheDocument();
  });

  it("M-12/L-20: polls multi-step async job via single-flight setTimeout with fake timers, aborts on unmount, aborts superseded EOL/search requests, and refreshes EOL manually", async () => {
    vi.useFakeTimers();
    setStoredToken("jwt-admin-poll");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-admin",
      username: "admin",
      email: "admin@hostgrid.local",
      role: "admin",
      is_active: true,
    });

    const mkJob = (status: string, current: number) => ({
      id: "job-multi-0001",
      job_type: "cve.rescan_fleet",
      status,
      progress_current: current,
      progress_total: 4,
      attempts: 1,
      max_attempts: 3,
      result: status === "completed" ? { hosts_rescanned: 4 } : null,
      error_detail: null,
      created_at: "2026-12-29T18:00:00Z",
      updated_at: "2026-12-29T18:00:01Z",
      finished_at: status === "completed" ? "2026-12-29T18:00:09Z" : null,
    });

    vi.spyOn(hostGridApi, "rescanFleetCvesAsync").mockResolvedValueOnce(mkJob("pending", 0));
    const getJobSpy = vi
      .spyOn(hostGridApi, "getOpsJob")
      .mockResolvedValueOnce(mkJob("running", 1))
      .mockResolvedValueOnce(mkJob("running", 2))
      .mockResolvedValueOnce(mkJob("completed", 4));

    const rPoll = render(
      <MemoryRouter>
        <AuthProvider>
          <CveSearchPage />
        </AuthProvider>
      </MemoryRouter>
    );

    await act(async () => {
      await Promise.resolve();
    });

    // Open admin feed disclosure and trigger async rescan
    fireEvent.click(screen.getByText(/Sincronización Offline de Feeds CVE/i));
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: /Re-escanear en 2º plano/i }));
      await Promise.resolve();
    });
    expect(screen.getByText(/0\/4 servidores/i)).toBeInTheDocument();

    // Step 1: pending -> running 1/4 after 3s
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(screen.getByText(/1\/4 servidores/i)).toBeInTheDocument();

    // Step 2: running 1/4 -> running 2/4 after 3s (recursive setTimeout)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(screen.getByText(/2\/4 servidores/i)).toBeInTheDocument();

    // Step 3: running 2/4 -> completed 4/4 after 3s, then stops polling
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(screen.getByText(/4\/4 servidores/i)).toBeInTheDocument();
    expect(getJobSpy).toHaveBeenCalledTimes(3);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(9_000);
    });
    expect(getJobSpy).toHaveBeenCalledTimes(3);

    // Poll error (ApiError & generic Error) surfaces alert
    vi.spyOn(hostGridApi, "rescanFleetCvesAsync")
      .mockResolvedValueOnce({ ...mkJob("pending", 0), id: "job-err-1" })
      .mockResolvedValueOnce({ ...mkJob("pending", 0), id: "job-err-2" })
      .mockResolvedValueOnce({ ...mkJob("running", 1), id: "job-abort-3" });
    getJobSpy
      .mockRejectedValueOnce(new ApiError(503, "Poll API 503"))
      .mockRejectedValueOnce(new Error("poll net err"));

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: /Re-escanear en 2º plano/i }));
      await Promise.resolve();
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(screen.getByText(/Poll API 503/i)).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: /Re-escanear en 2º plano/i }));
      await Promise.resolve();
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(
      screen.getByText(/Error consultando estado del trabajo en 2º plano/i)
    ).toBeInTheDocument();

    // Superseded listEolCatalog & manual refresh button + superseded searchCves abort cleanly
    const eolSignals: AbortSignal[] = [];
    const eolSpy = vi.spyOn(hostGridApi, "listEolCatalog").mockImplementation((_f, _l, _o, sig) => {
      if (sig) eolSignals.push(sig);
      if (eolSignals.length === 1) {
        return new Promise((_res, rej) => {
          sig?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
        });
      }
      return Promise.resolve({ items: [], total: 0, limit: 25, offset: 0 });
    });

    const eolDetails = screen
      .getByText(/Catálogo EOL Offline de Distribuciones Linux/i)
      .closest("details") as HTMLDetailsElement;
    eolDetails.open = true;
    fireEvent(eolDetails, new Event("toggle"));
    expect(eolSignals).toHaveLength(1);

    // Filter change supersedes and aborts the first in-flight EOL request
    await act(async () => {
      fireEvent.change(screen.getByLabelText(/Filtrar por familia/i), {
        target: { value: "debian" },
      });
      await Promise.resolve();
    });
    expect(eolSignals[0]?.aborted).toBe(true);

    // Manual refresh button triggers fresh EOL fetch
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: /Actualizar catálogo EOL/i }));
      await Promise.resolve();
    });
    expect(eolSpy).toHaveBeenCalledTimes(3);

    // Superseded searchCves aborts first request
    const searchSignals: AbortSignal[] = [];
    vi.spyOn(hostGridApi, "searchCves").mockImplementation((_q, sig) => {
      if (sig) searchSignals.push(sig);
      if (searchSignals.length === 1) {
        return new Promise((_res, rej) => {
          sig?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
        });
      }
      return Promise.resolve({ query: "curl", total: 0, items: [] });
    });
    const searchIn = screen.getByPlaceholderText(/CVE-2024-6387/i);
    fireEvent.change(searchIn, { target: { value: "openssl" } });
    fireEvent.submit(searchIn.closest("form")!);
    fireEvent.change(searchIn, { target: { value: "curl" } });
    await act(async () => {
      fireEvent.submit(searchIn.closest("form")!);
      await Promise.resolve();
    });
    expect(searchSignals[0]?.aborted).toBe(true);

    // In-flight poll + manual refresh job abort on unmount
    let pollAbortSig: AbortSignal | undefined;
    getJobSpy.mockImplementation((_id, sig) => {
      pollAbortSig = sig;
      return new Promise((_res, rej) => {
        sig?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
      });
    });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: /Re-escanear en 2º plano/i }));
      await Promise.resolve();
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(pollAbortSig).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: /Refrescar estado/i }));
    rPoll.unmount();
    expect(pollAbortSig?.aborted).toBe(true);
  });
});
