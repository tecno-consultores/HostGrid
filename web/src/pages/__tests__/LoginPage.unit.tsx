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
  });

  it("handles 1-step login success, login error, and recovery toggle during MFA challenge", async () => {
    const loginSpy = vi
      .spyOn(hostGridApi, "login")
      .mockRejectedValueOnce(new ApiError(423, "Cuenta bloqueada temporalmente"))
      .mockResolvedValueOnce({
        mfa_required: true,
        challenge_token: "placeholder-chal-token-1234567890",
        challenge_expires_at: "2026-12-05T00:00:00.000Z",
        username: "admin_u",
      });
    const verifySpy = vi
      .spyOn(hostGridApi, "verifyMfaLogin")
      .mockRejectedValueOnce(new ApiError(401, "Código MFA incorrecto"));

    const user = userEvent.setup();
    render(
      <AuthProvider>
        <LoginPage />
      </AuthProvider>
    );

    await user.type(screen.getByLabelText(/Usuario/i), "admin_u");
    await user.type(screen.getByLabelText(/Contraseña/i), "WrongPassword12345!");
    await user.click(screen.getByRole("button", { name: /Iniciar sesión/i }));
    expect(await screen.findByText(/Cuenta bloqueada temporalmente/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Iniciar sesión/i }));
    expect(await screen.findByText(/Verificación MFA TOTP requerida/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Usar código de recuperación/i }));
    await user.type(screen.getByLabelText(/Código de recuperación/i), "AAAA-BBBB-CCCC-DDDD");
    await user.click(screen.getByRole("button", { name: /Verificar código MFA/i }));
    expect(await screen.findByText(/Código MFA incorrecto/i)).toBeInTheDocument();
    expect(verifySpy).toHaveBeenCalledWith("placeholder-chal-token-1234567890", "AAAA-BBBB-CCCC-DDDD");

    await user.click(screen.getByRole("button", { name: /Volver al login/i }));
    await waitFor(() => expect(screen.getByLabelText(/Usuario/i)).toBeInTheDocument());
    expect(loginSpy).toHaveBeenCalledTimes(2);
    expect(screen.getByRole("main")).toBeInTheDocument();
  });

  it("displays idle logout notice when session expired due to STIG inactivity", async () => {
    vi.useFakeTimers();
    vi.spyOn(hostGridApi, "login").mockResolvedValueOnce({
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
    });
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
    fireEvent.change(screen.getByLabelText(/Contraseña/i), { target: { value: "LongEnoughPass12345!" } });
    await act(async () => {
      fireEvent.submit(screen.getByRole("button", { name: /Iniciar sesión/i }).closest("form")!);
      await Promise.resolve();
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15 * 60 * 1000 + 20_000);
    });
    expect(screen.getByText(/15 minutos de inactividad/i)).toBeInTheDocument();
    vi.useRealTimers();
  });
});
