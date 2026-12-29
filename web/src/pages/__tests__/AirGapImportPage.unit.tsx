// SPDX-License-Identifier: GPL-3.0-only

import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, hostGridApi, setStoredToken } from "../../api/client";
import { AuthProvider } from "../../context/AuthContext";
import { AirGapImportPage } from "../AirGapImportPage";

describe("AirGapImportPage", () => {
  afterEach(() => {
    setStoredToken(null);
    vi.restoreAllMocks();
  });

  it("handles drag-and-drop size validation, agentless JSON ingestion, and server error reporting", async () => {
    setStoredToken("jwt-op");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u1",
      username: "op",
      email: "op@hostgrid.local",
      role: "operator",
      is_active: true,
    });
    const importAgentlessSpy = vi
      .spyOn(hostGridApi, "importAgentless")
      .mockResolvedValueOnce({
        snapshot_id: "s-1",
        host_id: "h-leg",
        previous_snapshot_id: null,
        ingestion_source: "agentless_ssh",
        hardening_index: null,
        eol_status: "eol",
        findings_total: 2,
        critical_cves_count: 1,
        high_cves_count: 0,
        drift_summary: { new: 2, resolved: 0, persisted: 0 },
        bundle_sha256: null,
      })
      .mockRejectedValueOnce(new ApiError(422, "Esquema agentless inválido"));

    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <AuthProvider>
          <AirGapImportPage />
        </AuthProvider>
      </MemoryRouter>
    );

    // Wait for operator session so controls enable
    const textarea = await screen.findByLabelText(/JSON de collect_posix\.sh/i);
    await waitFor(() => expect(textarea).not.toBeDisabled());

    // Drag & drop oversized bundle triggers client limit error
    const dropzone = screen.getByText(/Arrastra un archivo/i).closest("div")!;
    const bigFile = new File(["x"], "huge.bundle", { type: "application/gzip" });
    Object.defineProperty(bigFile, "size", { value: 26 * 1024 * 1024 });
    fireEvent.dragOver(dropzone);
    fireEvent.drop(dropzone, { dataTransfer: { files: [bigFile] } });
    expect(screen.getByRole("alert")).toHaveTextContent(/límite máximo permitido de 25 MB/i);

    // Submit valid agentless JSON
    await user.click(textarea);
    await user.paste('{"hostname":"legacy-01"}');
    await user.click(screen.getByRole("button", { name: /Ingerir reporte Agentless/i }));
    expect(await screen.findByText(/Snapshot verificado e ingerido correctamente/i)).toBeInTheDocument();

    // Submit invalid JSON triggers error
    await user.click(textarea);
    await user.paste('{"hostname":"bad"}');
    await user.click(screen.getByRole("button", { name: /Ingerir reporte Agentless/i }));
    expect(await screen.findByText(/Esquema agentless inválido/i)).toBeInTheDocument();
    expect(importAgentlessSpy).toHaveBeenCalledTimes(2);

    // Syntax error JSON
    await user.clear(textarea);
    await user.click(textarea);
    await user.paste("not-json");
    await user.click(screen.getByRole("button", { name: /Ingerir reporte Agentless/i }));
    expect(await screen.findByText(/JSON agentless inválido/i)).toBeInTheDocument();

    // Drag leave, empty drop, valid .bundle upload error
    fireEvent.dragLeave(dropzone);
    fireEvent.drop(dropzone, { dataTransfer: { files: [] } });
    const bundleSpy = vi
      .spyOn(hostGridApi, "importBundle")
      .mockRejectedValueOnce(new ApiError(400, "Firma Ed25519 inválida"))
      .mockRejectedValueOnce(new Error("raw bundle err"));
    const goodFile = new File(["ok"], "snap.bundle", { type: "application/gzip" });
    fireEvent.drop(dropzone, { dataTransfer: { files: [goodFile] } });
    await user.click(screen.getByRole("button", { name: /Validar e Ingerir \.bundle/i }));
    expect(await screen.findByText(/Firma Ed25519 inválida/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Validar e Ingerir \.bundle/i }));
    expect(await screen.findByText(/Falló la verificación criptográfica/i)).toBeInTheDocument();
    expect(bundleSpy).toHaveBeenCalledTimes(2);

    // Empty file picker change and empty form submit guards
    const fileInput = screen.getByLabelText(/Seleccionar archivo \.bundle/i);
    fireEvent.change(fileInput, { target: { files: [] } });
    fireEvent.submit(screen.getByRole("button", { name: /Validar e Ingerir \.bundle/i }).closest("form")!);
    await user.clear(textarea);
    fireEvent.submit(screen.getByRole("button", { name: /Ingerir reporte Agentless/i }).closest("form")!);
  });

  it("disables dropzone and forms for viewer role", async () => {
    setStoredToken("jwt-viewer");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-v",
      username: "viewer1",
      email: "v@hostgrid.local",
      role: "viewer",
      is_active: true,
    });
    render(
      <MemoryRouter>
        <AuthProvider>
          <AirGapImportPage />
        </AuthProvider>
      </MemoryRouter>
    );
    expect(await screen.findByText(/solo lectura para importaciones/i)).toBeInTheDocument();
    const dropzone = screen.getByText(/Arrastra un archivo/i).closest("div")!;
    fireEvent.dragOver(dropzone);
    fireEvent.drop(dropzone, { dataTransfer: { files: [new File(["x"], "a.bundle")] } });
    expect(screen.getByLabelText(/JSON de collect_posix\.sh/i)).toBeDisabled();
  });
});
