// SPDX-License-Identifier: GPL-3.0-only

import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, hostGridApi, setStoredToken } from "../../api/client";
import { AuthProvider } from "../../context/AuthContext";
import { LoginPage } from "../LoginPage";

describe("LoginPage", () => {
  afterEach(() => {
    setStoredToken(null);
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it("handles trimmed credentials, ApiError & generic login errors, MFA challenge, TOTP/recovery mode switch, and MFA verify errors", async () => {
    const loginSpy = vi
      .spyOn(hostGridApi, "login")
      .mockRejectedValueOnce(new ApiError(423, "Cuenta bloqueada temporalmente"))
      .mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValueOnce({
        mfa_required: true,
        challenge_token: "placeholder-chal-token-1234567890",
        challenge_expires_at: "2026-12-05T00:00:00.000Z",
        username: "admin_u",
      });
    const verifySpy = vi
      .spyOn(hostGridApi, "verifyMfaLogin")
      .mockRejectedValueOnce(new ApiError(401, "Código MFA incorrecto"))
      .mockRejectedValueOnce(new Error("network"));

    const user = userEvent.setup();
    render(
      <AuthProvider>
        <LoginPage />
      </AuthProvider>
    );

    await user.type(screen.getByLabelText(/Usuario/i), "  admin_u  ");
    await user.type(screen.getByLabelText(/Contraseña/i), "WrongPassword12345!");
    await user.click(screen.getByRole("button", { name: /Iniciar sesión/i }));
    expect(await screen.findByText(/Cuenta bloqueada temporalmente/i)).toBeInTheDocument();
    expect(loginSpy).toHaveBeenLastCalledWith("admin_u", "WrongPassword12345!");

    // Generic non-ApiError login fallback
    await user.click(screen.getByRole("button", { name: /Iniciar sesión/i }));
    expect(await screen.findByText(/No fue posible autenticar la sesión/i)).toBeInTheDocument();

    // Enter MFA challenge (starts in 6-digit TOTP mode)
    await user.click(screen.getByRole("button", { name: /Iniciar sesión/i }));
    expect(await screen.findByText(/Verificación MFA TOTP requerida/i)).toBeInTheDocument();
    const totpInput = screen.getByLabelText(/Código de verificación \(6 dígitos\)/i);
    expect(totpInput).toHaveAttribute("inputmode", "numeric");
    expect(totpInput).toHaveAttribute("maxlength", "6");
    expect(totpInput).toHaveAttribute("placeholder", "123456");

    // Switch to recovery code mode -> clears input & updates attributes
    await user.click(screen.getByRole("button", { name: /Usar código de recuperación/i }));
    const recInput = screen.getByLabelText(/Código de recuperación de un solo uso/i);
    expect(recInput).toHaveAttribute("inputmode", "text");
    expect(recInput).toHaveAttribute("maxlength", "32");
    expect(recInput).toHaveAttribute("placeholder", "XXXX-XXXX-XXXX-XXXX");
    await user.type(recInput, " AAAA-BBBB-CCCC-DDDD ");
    await user.click(screen.getByRole("button", { name: /Verificar código MFA/i }));
    expect(await screen.findByText(/Código MFA incorrecto/i)).toBeInTheDocument();
    expect(verifySpy).toHaveBeenCalledWith("placeholder-chal-token-1234567890", "AAAA-BBBB-CCCC-DDDD");

    // Generic non-ApiError MFA verification fallback
    await user.click(screen.getByRole("button", { name: /Verificar código MFA/i }));
    expect(await screen.findByText(/Código TOTP o de recuperación inválido/i)).toBeInTheDocument();

    // Toggle back to TOTP clears error & input
    await user.click(screen.getByRole("button", { name: /Usar código TOTP de 6 dígitos/i }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.getByLabelText(/Código de verificación \(6 dígitos\)/i)).toHaveValue("");

    await user.click(screen.getByRole("button", { name: /Volver al login/i }));
    await waitFor(() => expect(screen.getByLabelText(/Usuario/i)).toBeInTheDocument());
    expect(loginSpy).toHaveBeenCalledTimes(3);
    expect(screen.getByRole("main")).toBeInTheDocument();
  });

  it("displays idle logout notice when session expired due to STIG inactivity and clears it on next submit", async () => {
    vi.useFakeTimers();
    vi.spyOn(hostGridApi, "login")
      .mockResolvedValueOnce({
        access_token: "tok-idle",
        token_type: "bearer",
        expires_at: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
        user: {
          id: "u-idle",
          username: "idle_user",
          email: "idle@hostgrid.local",
          role: "viewer",
          is_active: true,
          mfa_enabled: false,
        },
      })
      .mockRejectedValueOnce(new ApiError(401, "Credenciales inválidas"));
    vi.spyOn(hostGridApi, "logout").mockResolvedValue({
      status: "logged_out",
      revoked_at: new Date().toISOString(),
    });
    render(
      <AuthProvider>
        <LoginPage />
      </AuthProvider>
    );
    fireEvent.change(screen.getByLabelText(/Usuario/i), { target: { value: "idle_user" } });
    fireEvent.change(screen.getByLabelText(/Contraseña/i), {
      target: { value: "LongEnoughPass12345!" },
    });
    await act(async () => {
      fireEvent.submit(screen.getByRole("button", { name: /Iniciar sesión/i }).closest("form")!);
      await Promise.resolve();
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15 * 60 * 1000 + 20_000);
    });
    expect(screen.getByText(/15 minutos de inactividad/i)).toBeInTheDocument();

    // Next submit clears idleNotice
    await act(async () => {
      fireEvent.submit(screen.getByRole("button", { name: /Iniciar sesión/i }).closest("form")!);
      await Promise.resolve();
    });
    expect(screen.queryByText(/15 minutos de inactividad/i)).not.toBeInTheDocument();
  });
});
