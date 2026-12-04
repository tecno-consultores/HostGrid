// SPDX-License-Identifier: GPL-3.0-only

import { act, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { hostGridApi, setStoredToken } from "../../api/client";
import { AuthProvider, IDLE_TIMEOUT_MS, useAuth } from "../AuthContext";
import type { TokenResponse, UserProfile } from "../../types/api";

const DEMO_USER: UserProfile = {
  id: "u-1",
  username: "operador",
  email: "op@hostgrid.local",
  role: "operator",
  is_active: true,
  mfa_enabled: false,
};

function SessionProbe() {
  const { user, loading, idleNotice, applySession } = useAuth();
  if (loading) return <span>loading</span>;
  return (
    <div>
      <span data-testid="user">{user ? user.username : "anon"}</span>
      <span data-testid="idle">{idleNotice ?? ""}</span>
      <button
        type="button"
        onClick={() =>
          applySession({
            access_token: "tok-initial",
            token_type: "bearer",
            expires_at: new Date(Date.now() + 4 * 60 * 1000).toISOString(),
            user: DEMO_USER,
          })
        }
      >
        seed
      </button>
    </div>
  );
}

describe("AuthContext STIG idle timeout and sliding refresh", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
    setStoredToken(null);
  });

  it("refreshes active session before expiry and logs out after 15 minutes of inactivity", async () => {
    vi.useFakeTimers();
    const refreshedResp: TokenResponse = {
      access_token: "tok-refreshed",
      token_type: "bearer",
      expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
      user: DEMO_USER,
    };
    const refreshSpy = vi
      .spyOn(hostGridApi, "refreshSession")
      .mockResolvedValue(refreshedResp);
    const logoutSpy = vi
      .spyOn(hostGridApi, "logout")
      .mockResolvedValue({ status: "logged_out", revoked_at: new Date().toISOString() });

    render(
      <AuthProvider>
        <SessionProbe />
      </AuthProvider>
    );

    await act(async () => {
      screen.getByRole("button", { name: "seed" }).click();
    });
    expect(screen.getByTestId("user")).toHaveTextContent("operador");

    // Advance 65s so sliding refresh fires (expires in 4m, refresh threshold 3m -> 60s delay)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(65_000);
    });
    expect(refreshSpy).toHaveBeenCalledTimes(1);

    // Advance past full 15m idle timeout without activity
    await act(async () => {
      await vi.advanceTimersByTimeAsync(IDLE_TIMEOUT_MS + 20_000);
    });
    expect(logoutSpy).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("user")).toHaveTextContent("anon");
    expect(screen.getByTestId("idle")).toHaveTextContent(/15 minutos de inactividad/i);
  });
});
