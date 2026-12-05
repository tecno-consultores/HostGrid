// SPDX-License-Identifier: GPL-3.0-only

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { hostGridApi, setStoredToken } from "../../api/client";
import { AuthProvider } from "../../context/AuthContext";
import { Layout } from "../Layout";

describe("Layout", () => {
  afterEach(() => {
    setStoredToken(null);
    vi.restoreAllMocks();
  });

  it("renders skip link, verifies WORM valid/broken/error states, validates 15-char STIG password, and disables MFA", async () => {
    setStoredToken("jwt-op");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u1",
      username: "op_user",
      email: "op@hostgrid.local",
      role: "operator",
      is_active: true,
      mfa_enabled: true,
    });
    const wormSpy = vi
      .spyOn(hostGridApi, "verifyWormAudit")
      .mockResolvedValueOnce({
        valid: true,
        checked_records: 12,
        first_seq_num: 1,
        last_seq_num: 12,
        last_record_hash: "a".repeat(64),
        broken_at_seq_num: null,
      })
      .mockResolvedValueOnce({
        valid: false,
        checked_records: 12,
        first_seq_num: 1,
        last_seq_num: 12,
        last_record_hash: "a".repeat(64),
        broken_at_seq_num: 5,
      })
      .mockRejectedValueOnce(new Error("down"));
    const disableSpy = vi.spyOn(hostGridApi, "disableMfa").mockResolvedValue({
      access_token: "jwt-nomfa",
      token_type: "bearer",
      expires_at: "2026-12-05T00:00:00.000Z",
      user: {
        id: "u1",
        username: "op_user",
        email: "op@hostgrid.local",
        role: "operator",
        is_active: true,
        mfa_enabled: false,
      },
    });

    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <AuthProvider>
          <Layout>
            <p>Contenido principal</p>
          </Layout>
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText("op_user")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Saltar al contenido principal/i })).toHaveAttribute(
      "href",
      "#main-content"
    );

    const wormBtn = screen.getByRole("button", { name: /Verificar WORM/i });
    await user.click(wormBtn);
    expect(await screen.findByText("WORM OK (12)")).toBeInTheDocument();
    await user.click(wormBtn);
    expect(await screen.findByText("WORM ROTO (#5)")).toBeInTheDocument();
    await user.click(wormBtn);
    expect(await screen.findByText("Error WORM")).toBeInTheDocument();
    expect(wormSpy).toHaveBeenCalledTimes(3);

    // Password change validates >=15 chars client-side
    await user.click(screen.getByRole("button", { name: /Cambiar contraseña/i }));
    await user.type(screen.getByLabelText(/Contraseña actual/i, { selector: "#self-current-password" }), "old-password-15chars!");
    await user.type(screen.getByLabelText(/Nueva contraseña \(mín\. 15 caracteres\)/i), "short-14-chars");
    await user.click(screen.getByRole("button", { name: /Actualizar contraseña/i }));
    expect(await screen.findByText(/al menos 15 caracteres/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Mostrar/i }));
    await user.click(screen.getAllByRole("button", { name: /^Cerrar$/i })[0]!);

    // Disable MFA flow
    await user.click(screen.getByRole("button", { name: /MFA ON/i }));
    await user.type(screen.getByLabelText(/Contraseña actual/i, { selector: "#mfa-disable-pw" }), "valid-pass-15-chars!");
    await user.type(screen.getByLabelText(/Código TOTP o de recuperación/i), "123456");
    await user.click(screen.getByRole("button", { name: /Desactivar MFA/i }));
    await waitFor(() => expect(disableSpy).toHaveBeenCalledWith("valid-pass-15-chars!", "123456"));
  });
});
