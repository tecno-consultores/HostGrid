// SPDX-License-Identifier: GPL-3.0-only

import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, hostGridApi, setStoredToken } from "../../api/client";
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
    const disableSpy = vi
      .spyOn(hostGridApi, "disableMfa")
      .mockRejectedValueOnce(new ApiError(400, "Código MFA inválido"))
      .mockRejectedValueOnce(new Error("net"))
      .mockResolvedValue({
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
    vi.spyOn(hostGridApi, "changePassword")
      .mockRejectedValueOnce(new ApiError(400, "Clave actual incorrecta"))
      .mockRejectedValueOnce(new Error("pw net"));
    vi.spyOn(hostGridApi, "regenerateRecoveryCodes")
      .mockRejectedValueOnce(new ApiError(403, "Step-Up rechazado"))
      .mockRejectedValueOnce(new Error("regen net"));
    vi.spyOn(hostGridApi, "enrollMfa")
      .mockRejectedValueOnce(new ApiError(500, "Vault cerrado"))
      .mockRejectedValueOnce(new Error("enroll net"))
      .mockResolvedValueOnce({
        secret_b32: "JBSWY3DPEHPK3PXP", // qa-secret-fixture-ok
        otpauth_uri: "otpauth://totp/HostGrid:op_user?secret=JBSWY3DPEHPK3PXP", // qa-secret-fixture-ok
        issuer: "HostGrid",
        digits: 6,
        period_sec: 30,
      });
    vi.spyOn(hostGridApi, "confirmMfa")
      .mockRejectedValueOnce(new ApiError(400, "OTP expirado"))
      .mockRejectedValueOnce(new Error("confirm net"));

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
    expect(screen.getByText("v0.3.3")).toBeInTheDocument();
    expect(document.querySelectorAll("dialog h1")).toHaveLength(0);
    expect(document.querySelectorAll("dialog h2")).toHaveLength(2);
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

    // Password change validates >=15 chars client-side & handles ApiError + generic error
    await user.click(screen.getByRole("button", { name: /Cambiar contraseña/i }));
    await user.type(screen.getByLabelText(/Contraseña actual/i, { selector: "#self-current-password" }), "old-password-15chars!");
    const newPwField = screen.getByLabelText(/Nueva contraseña \(mín\. 15 caracteres\)/i);
    await user.type(newPwField, "short-14-chars");
    await user.click(screen.getByRole("button", { name: /Actualizar contraseña/i }));
    expect(await screen.findByText(/al menos 15 caracteres/i)).toBeInTheDocument();
    await user.clear(newPwField);
    await user.type(newPwField, "valid-new-password-15!");
    await user.click(screen.getByRole("button", { name: /Actualizar contraseña/i }));
    expect(await screen.findByText(/Clave actual incorrecta/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Actualizar contraseña/i }));
    expect(await screen.findByText(/Error actualizando contraseña/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Mostrar/i }));
    await user.click(screen.getAllByRole("button", { name: /^Cerrar$/i })[0]!);

    // Regenerate recovery codes empty + ApiError + generic error, then Disable MFA errors + success
    await user.click(screen.getByRole("button", { name: /MFA ON/i }));
    const regenInput = screen.getByLabelText(/Código Step-Up para regenerar códigos/i);
    await user.type(regenInput, "   ");
    fireEvent.submit(regenInput.closest("form")!);
    expect(await screen.findByText(/Ingresa un código TOTP o de recuperación/i)).toBeInTheDocument();
    await user.clear(regenInput);
    await user.type(regenInput, "123456");
    await user.click(screen.getByRole("button", { name: /Regenerar códigos de recuperación/i }));
    expect(await screen.findByText(/Step-Up rechazado/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Regenerar códigos de recuperación/i }));
    expect(await screen.findByText(/Error regenerando códigos de recuperación/i)).toBeInTheDocument();

    await user.type(screen.getByLabelText(/Contraseña actual/i, { selector: "#mfa-disable-pw" }), "valid-pass-15-chars!");
    await user.type(screen.getByLabelText(/Código TOTP o de recuperación/i), "123456");
    await user.click(screen.getByRole("button", { name: /Desactivar MFA/i }));
    expect(await screen.findByText(/Código MFA inválido/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Desactivar MFA/i }));
    expect(await screen.findByText(/No se pudo desactivar MFA/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Desactivar MFA/i }));
    await waitFor(() => expect(disableSpy).toHaveBeenCalledWith("valid-pass-15-chars!", "123456"));

    // Enroll MFA errors + confirm MFA errors (now that user.mfa_enabled === false)
    await user.click(screen.getByRole("button", { name: /Generar secreto TOTP/i }));
    expect(await screen.findByText(/Vault cerrado/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Generar secreto TOTP/i }));
    expect(await screen.findByText(/Error iniciando enrolamiento MFA/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Generar secreto TOTP/i }));
    const enrollOtp = await screen.findByLabelText(/Confirmar con código TOTP/i);
    await user.type(enrollOtp, "123456");
    await user.click(screen.getByRole("button", { name: /Confirmar y activar MFA/i }));
    expect(await screen.findByText(/OTP expirado/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Confirmar y activar MFA/i }));
    expect(await screen.findByText(/Código TOTP inválido/i)).toBeInTheDocument();
  });
});
