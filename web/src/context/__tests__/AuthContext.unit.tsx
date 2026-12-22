// SPDX-License-Identifier: GPL-3.0-only

import { act, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { getStoredToken, hostGridApi, setStoredToken } from "../../api/client";
import {
  AuthProvider,
  computeRefreshDelayMs,
  IDLE_TIMEOUT_MS,
  PRIVILEGED_IDLE_TIMEOUT_MS,
  REFRESH_BEFORE_EXPIRY_MS,
  resolveIdleTimeoutMs,
  useAuth,
} from "../AuthContext";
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

    // Re-seeding session clears idleNotice
    await act(async () => {
      screen.getByRole("button", { name: "seed" }).click();
    });
    expect(screen.getByTestId("idle")).toHaveTextContent("");
  });

  it("computes refresh delays accurately across null, invalid, imminent, and normal expiry timestamps", () => {
    expect(computeRefreshDelayMs(null)).toBe(10 * 60 * 1000);
    expect(resolveIdleTimeoutMs("admin")).toBe(PRIVILEGED_IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs("approver")).toBe(PRIVILEGED_IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs("operator")).toBe(IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs(undefined)).toBe(IDLE_TIMEOUT_MS);
    expect(computeRefreshDelayMs("not-an-iso")).toBe(10 * 60 * 1000);
    expect(computeRefreshDelayMs(new Date(Date.now() + 10_000).toISOString())).toBe(30_000);
    const delay = computeRefreshDelayMs(new Date(Date.now() + 5 * 60 * 1000).toISOString());
    expect(delay).toBeGreaterThanOrEqual(115_000);
    expect(delay).toBeLessThanOrEqual(125_000);
  });

  it("throws when useAuth is called outside AuthProvider and clears invalid stored token on mount", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    expect(() => render(<SessionProbe />)).toThrow(/useAuth must be used inside AuthProvider/);
    errSpy.mockRestore();

    setStoredToken("expired-tok");
    let rejectMe!: (err: Error) => void;
    vi.spyOn(hostGridApi, "me").mockImplementationOnce(
      () => new Promise<UserProfile>((_res, rej) => { rejectMe = rej; })
    );
    render(
      <AuthProvider>
        <SessionProbe />
      </AuthProvider>
    );
    expect(screen.getByText("loading")).toBeInTheDocument();
    await act(async () => {
      rejectMe(new Error("401"));
    });
    expect(await screen.findByTestId("user")).toHaveTextContent("anon");
    expect(getStoredToken()).toBeNull();
  });

  it("uses fallback refresh interval on missing/invalid expires_at and resets idle clock on activity", async () => {
    vi.useFakeTimers();
    const refreshSpy = vi
      .spyOn(hostGridApi, "refreshSession")
      .mockRejectedValueOnce(new Error("transient network error"));

    function ActivityProbe() {
      const { user, applySession, clearIdleNotice } = useAuth();
      return (
        <div>
          <span data-testid="u">{user?.username ?? "anon"}</span>
          <button
            type="button"
            onClick={() => {
              clearIdleNotice();
              applySession({
                access_token: "tok-no-exp",
                token_type: "bearer",
                expires_at: "not-a-date",
                user: DEMO_USER,
              });
            }}
          >
            seed-bad-exp
          </button>
        </div>
      );
    }

    render(
      <AuthProvider>
        <ActivityProbe />
      </AuthProvider>
    );

    await act(async () => {
      screen.getByRole("button", { name: "seed-bad-exp" }).click();
    });
    // Trigger activity before fallback 10m refresh
    await act(async () => {
      await vi.advanceTimersByTimeAsync(9 * 60 * 1000);
      window.dispatchEvent(new Event("keydown"));
      await vi.advanceTimersByTimeAsync(2 * 60 * 1000);
    });
    expect(refreshSpy).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("u")).toHaveTextContent("operador");
  });

  it("handles 1-step login, 2-step MFA challenge, verifyMfa, mount me() hydration, logout without token, and activity listeners cleanup", async () => {
    expect(IDLE_TIMEOUT_MS).toBe(15 * 60 * 1000);
    expect(REFRESH_BEFORE_EXPIRY_MS).toBe(3 * 60 * 1000);

    setStoredToken("existing-tok");
    vi.spyOn(hostGridApi, "me").mockResolvedValueOnce(DEMO_USER);
    const logoutSpy = vi
      .spyOn(hostGridApi, "logout")
      .mockResolvedValue({ status: "logged_out", revoked_at: "2026-12-04T20:00:00.000Z" });
    const loginSpy = vi
      .spyOn(hostGridApi, "login")
      .mockResolvedValueOnce({
        mfa_required: true,
        challenge_token: "chal-1",
        challenge_expires_at: "2026-12-05T00:00:00.000Z",
        username: "operador",
      })
      .mockResolvedValueOnce({
        mfa_required: false,
        access_token: "tok-1step",
        token_type: "bearer",
        expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
        user: DEMO_USER,
      });
    const verifySpy = vi.spyOn(hostGridApi, "verifyMfaLogin").mockResolvedValueOnce({
      access_token: "tok-mfa",
      token_type: "bearer",
      expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
      user: DEMO_USER,
    });

    let ctxRef: ReturnType<typeof useAuth> | null = null;
    function FullProbe() {
      const ctx = useAuth();
      ctxRef = ctx;
      return <span data-testid="u2">{ctx.loading ? "loading" : (ctx.user?.username ?? "anon")}</span>;
    }

    const { unmount } = render(
      <AuthProvider>
        <FullProbe />
      </AuthProvider>
    );

    expect(await screen.findByTestId("u2")).toHaveTextContent("operador");

    // Logout with token calls API and clears stored token + localStorage/sessionStorage (SEG-14)
    window.localStorage.setItem("hg_sensitive_cache", "secret-val");
    act(() => {
      ctxRef!.logout();
    });
    expect(logoutSpy).toHaveBeenCalledTimes(1);
    expect(getStoredToken()).toBeNull();
    expect(window.localStorage.getItem("hg_sensitive_cache")).toBeNull();
    expect(screen.getByTestId("u2")).toHaveTextContent("anon");

    // Logout without token skips API call
    act(() => {
      ctxRef!.logout();
    });
    expect(logoutSpy).toHaveBeenCalledTimes(1);

    // 2-step MFA challenge returns challenge without authenticating
    let challengeRes: unknown = null;
    await act(async () => {
      challengeRes = await ctxRef!.login("operador", "pass12345678901");
    });
    expect(challengeRes).toMatchObject({ mfa_required: true, challenge_token: "chal-1" });
    expect(getStoredToken()).toBeNull();

    // verifyMfa authenticates and stores token
    await act(async () => {
      await ctxRef!.verifyMfa("chal-1", "123456");
    });
    expect(verifySpy).toHaveBeenCalledWith("chal-1", "123456");
    expect(getStoredToken()).toBe("tok-mfa");

    // 1-step login returns null and stores token
    let directRes: unknown = "sentinel";
    await act(async () => {
      directRes = await ctxRef!.login("operador", "pass12345678901");
    });
    expect(directRes).toBeNull();
    expect(getStoredToken()).toBe("tok-1step");
    expect(loginSpy).toHaveBeenCalledTimes(2);

    // Dispatch all tracked activity events and verify unmount cleanup removes listeners and clears timers
    const removeEvtSpy = vi.spyOn(window, "removeEventListener");
    const clearIntSpy = vi.spyOn(window, "clearInterval");
    for (const ev of ["pointerdown", "keydown", "scroll", "touchstart", "focus"]) {
      window.dispatchEvent(new Event(ev));
    }
    unmount();
    expect(removeEvtSpy).toHaveBeenCalledWith("pointerdown", expect.any(Function));
    expect(removeEvtSpy).toHaveBeenCalledWith("keydown", expect.any(Function));
    expect(clearIntSpy).toHaveBeenCalled();
  });
});
