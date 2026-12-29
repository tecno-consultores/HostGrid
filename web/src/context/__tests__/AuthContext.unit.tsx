// SPDX-License-Identifier: GPL-3.0-only

import { act, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, getStoredToken, hostGridApi, setStoredToken } from "../../api/client";
import {
  AuthProvider,
  computeRefreshDelayMs,
  computeRefreshRetryDelayMs,
  decodeJwtExpiresAtIso,
  IDLE_TIMEOUT_MS,
  MAX_REFRESH_RETRIES,
  PRIVILEGED_IDLE_TIMEOUT_MS,
  REFRESH_BEFORE_EXPIRY_MS,
  REFRESH_RETRY_BASE_MS,
  REFRESH_RETRY_MAX_MS,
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

const ADMIN_USER: UserProfile = {
  id: "u-adm",
  username: "admin_sec",
  email: "admin@hostgrid.local",
  role: "admin",
  is_active: true,
  mfa_enabled: true,
};

function makeJwtWithExp(expSeconds: number, extra: Record<string, unknown> = {}): string {
  const toBase64Url = (obj: unknown) =>
    btoa(JSON.stringify(obj)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `${toBase64Url({ alg: "HS256", typ: "JWT" })}.${toBase64Url({ sub: "u-1", exp: expSeconds, ...extra })}.sig`;
}

function SessionProbe({ seedUser = DEMO_USER }: { readonly seedUser?: UserProfile }) {
  const { user, loading, idleNotice, applySession, clearIdleNotice } = useAuth();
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
            user: seedUser,
          })
        }
      >
        seed
      </button>
      <button type="button" onClick={clearIdleNotice}>
        clear-idle
      </button>
    </div>
  );
}

describe("REQ-007 AuthContext STIG idle timeout, sliding refresh, JWT hydration, and ordered logout", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
    setStoredToken(null);
    window.localStorage.clear();
    window.sessionStorage.clear();
  });

  it("REQ-007: enforces strict 10-minute privileged (admin) idle timeout even when sliding refresh returns a freshly cloned user object", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-29T12:00:00.000Z"));

    const refreshSpy = vi.spyOn(hostGridApi, "refreshSession").mockImplementation(async () => ({
      access_token: "tok-admin-2",
      token_type: "bearer",
      expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
      // Fresh JSON-deserialized user object with identical id & role must NOT reset idle clock
      user: { ...ADMIN_USER },
    }));
    const logoutSpy = vi
      .spyOn(hostGridApi, "logout")
      .mockResolvedValue({ status: "logged_out", revoked_at: new Date().toISOString() });

    render(
      <AuthProvider>
        <SessionProbe seedUser={ADMIN_USER} />
      </AuthProvider>
    );

    await act(async () => {
      screen.getByRole("button", { name: "seed" }).click();
    });
    expect(screen.getByTestId("user")).toHaveTextContent("admin_sec");

    // Advance 65s so sliding refresh fires (expires in 4m, threshold 3m -> 60s delay)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(65_000);
    });
    expect(refreshSpy).toHaveBeenCalledTimes(1);
    expect(getStoredToken()).toBe("tok-admin-2");
    expect(screen.getByTestId("user")).toHaveTextContent("admin_sec");

    // At 9m45s elapsed since seed (585s < 600s), admin must still be logged in
    await act(async () => {
      await vi.advanceTimersByTimeAsync(520_000);
    });
    expect(logoutSpy).not.toHaveBeenCalled();
    expect(screen.getByTestId("user")).toHaveTextContent("admin_sec");

    // Advance 30s -> 10m15s from last real activity (only 9m10s since refresh!): must log out strictly at 10m
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    expect(logoutSpy).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("user")).toHaveTextContent("anon");
    expect(screen.getByTestId("idle")).toHaveTextContent(/10 minutos de inactividad/i);

    await act(async () => {
      screen.getByRole("button", { name: "clear-idle" }).click();
    });
    expect(screen.getByTestId("idle")).toHaveTextContent("");
  });

  it("REQ-007: enforces strict 15-minute standard (operator) idle timeout even when sliding refresh returns a freshly cloned user object", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-29T13:00:00.000Z"));

    const refreshSpy = vi.spyOn(hostGridApi, "refreshSession").mockImplementation(async () => ({
      access_token: "tok-op-2",
      token_type: "bearer",
      expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
      user: { ...DEMO_USER },
    }));
    const logoutSpy = vi
      .spyOn(hostGridApi, "logout")
      .mockResolvedValue({ status: "logged_out", revoked_at: new Date().toISOString() });

    render(
      <AuthProvider>
        <SessionProbe seedUser={DEMO_USER} />
      </AuthProvider>
    );

    await act(async () => {
      screen.getByRole("button", { name: "seed" }).click();
    });
    expect(screen.getByTestId("user")).toHaveTextContent("operador");

    // Advance 65s so sliding refresh fires with fresh user clone
    await act(async () => {
      await vi.advanceTimersByTimeAsync(65_000);
    });
    expect(refreshSpy).toHaveBeenCalledTimes(1);
    expect(getStoredToken()).toBe("tok-op-2");

    // At 14m45s elapsed since seed (885s < 900s), operator must still be logged in
    await act(async () => {
      await vi.advanceTimersByTimeAsync(820_000);
    });
    expect(logoutSpy).not.toHaveBeenCalled();
    expect(screen.getByTestId("user")).toHaveTextContent("operador");

    // Advance 30s -> 15m15s from last activity (only 14m10s since refresh!): must log out strictly at 15m
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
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

  it("REQ-007: logout() deduplicates concurrent calls and awaits server revocation BEFORE purging localStorage, sessionStorage, and window.caches", async () => {
    const origCaches = Object.getOwnPropertyDescriptor(window, "caches");
    const deleteCacheSpy = vi.fn().mockResolvedValue(true);
    const keysCacheSpy = vi.fn().mockResolvedValue(["hg-assets-v1", "hg-api-v1"]);
    Object.defineProperty(window, "caches", {
      configurable: true,
      value: { keys: keysCacheSpy, delete: deleteCacheSpy },
    });

    try {
      let resolveLogout!: (v: { status: "logged_out"; revoked_at: string }) => void;
      const logoutSpy = vi
        .spyOn(hostGridApi, "logout")
        .mockImplementationOnce(
          () =>
            new Promise((res) => {
              resolveLogout = res;
            })
        )
        .mockRejectedValueOnce(new Error("server unreachable"));

      let ctxRef: ReturnType<typeof useAuth> | null = null;
      function LogoutProbe() {
        const ctx = useAuth();
        ctxRef = ctx;
        return <span data-testid="u-out">{ctx.user?.username ?? "anon"}</span>;
      }

      render(
        <AuthProvider>
          <LogoutProbe />
        </AuthProvider>
      );

      await act(async () => {
        ctxRef!.applySession({
          access_token: "tok-live",
          token_type: "bearer",
          expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
          user: ADMIN_USER,
        });
      });
      window.localStorage.setItem("hg_sensitive_cache", "secret-val");
      window.sessionStorage.setItem("hg_draft_form", "draft-val");

      // Invoke concurrent logout() calls: must deduplicate to a single API call
      let p1!: Promise<void>;
      let p2!: Promise<void>;
      act(() => {
        p1 = ctxRef!.logout();
        p2 = ctxRef!.logout();
      });
      expect(logoutSpy).toHaveBeenCalledTimes(1);

      // While server revocation is still in flight, storage & token MUST NOT be purged yet
      expect(getStoredToken()).toBe("tok-live");
      expect(window.localStorage.getItem("hg_sensitive_cache")).toBe("secret-val");
      expect(window.sessionStorage.getItem("hg_draft_form")).toBe("draft-val");
      expect(deleteCacheSpy).not.toHaveBeenCalled();
      expect(screen.getByTestId("u-out")).toHaveTextContent("admin_sec");

      // Complete server revocation -> finally purges browser storage & caches
      await act(async () => {
        resolveLogout({ status: "logged_out", revoked_at: "2026-12-29T12:00:00.000Z" });
        await Promise.all([p1, p2]);
        await Promise.resolve();
      });

      expect(getStoredToken()).toBeNull();
      expect(window.localStorage.getItem("hg_sensitive_cache")).toBeNull();
      expect(window.sessionStorage.getItem("hg_draft_form")).toBeNull();
      expect(keysCacheSpy).toHaveBeenCalledTimes(1);
      expect(deleteCacheSpy).toHaveBeenCalledWith("hg-assets-v1");
      expect(deleteCacheSpy).toHaveBeenCalledWith("hg-api-v1");
      expect(screen.getByTestId("u-out")).toHaveTextContent("anon");

      // Logout still purges storage in finally even when server revocation fails
      await act(async () => {
        ctxRef!.applySession({
          access_token: "tok-offline",
          token_type: "bearer",
          expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
          user: DEMO_USER,
        });
      });
      window.localStorage.setItem("hg_offline_secret", "must-purge");
      await act(async () => {
        await ctxRef!.logout();
      });
      expect(logoutSpy).toHaveBeenCalledTimes(2);
      expect(getStoredToken()).toBeNull();
      expect(window.localStorage.getItem("hg_offline_secret")).toBeNull();

      // Logout without token skips API call cleanly
      await act(async () => {
        await ctxRef!.logout();
      });
      expect(logoutSpy).toHaveBeenCalledTimes(2);
    } finally {
      if (origCaches) {
        Object.defineProperty(window, "caches", origCaches);
      } else {
        Reflect.deleteProperty(window, "caches");
      }
    }
  });

  it("REQ-007: mount hydration decodes JWT exp claim for sliding refresh and guards unmount cancellation", async () => {
    vi.useFakeTimers();
    const baseNow = new Date("2026-12-29T14:00:00.000Z").getTime();
    vi.setSystemTime(baseNow);

    // Direct unit checks for decodeJwtExpiresAtIso edge cases
    const expSec = Math.floor((baseNow + 4 * 60 * 1000) / 1000);
    const jwtWithBase64UrlChars = makeJwtWithExp(expSec, { tag: "a?b>c~~>" });
    expect(decodeJwtExpiresAtIso(jwtWithBase64UrlChars)).toBe(new Date(expSec * 1000).toISOString());
    expect(decodeJwtExpiresAtIso("not-a-jwt")).toBeNull();
    expect(decodeJwtExpiresAtIso("hdr..sig")).toBeNull();
    expect(decodeJwtExpiresAtIso("hdr.!!!not-b64!!!.sig")).toBeNull();
    expect(decodeJwtExpiresAtIso(`hdr.${btoa("null")}.sig`)).toBeNull();
    expect(decodeJwtExpiresAtIso(`hdr.${btoa("123")}.sig`)).toBeNull();
    expect(decodeJwtExpiresAtIso(`hdr.${btoa(JSON.stringify({ exp: 0 }))}.sig`)).toBeNull();
    expect(decodeJwtExpiresAtIso(`hdr.${btoa(JSON.stringify({ exp: "bad" }))}.sig`)).toBeNull();

    // Hydrate from stored JWT with exp = now + 4m -> refresh must fire at ~60s (NOT 10m fallback)
    setStoredToken(jwtWithBase64UrlChars);
    vi.spyOn(hostGridApi, "me").mockResolvedValueOnce(DEMO_USER);
    const refreshSpy = vi.spyOn(hostGridApi, "refreshSession").mockResolvedValueOnce({
      access_token: "tok-hydr-2",
      token_type: "bearer",
      expires_at: new Date(baseNow + 20 * 60 * 1000).toISOString(),
      user: { ...DEMO_USER },
    });

    const { unmount } = render(
      <AuthProvider>
        <SessionProbe />
      </AuthProvider>
    );

    await act(async () => {
      await Promise.resolve();
    });
    expect(screen.getByTestId("user")).toHaveTextContent("operador");

    await act(async () => {
      await vi.advanceTimersByTimeAsync(65_000);
    });
    expect(refreshSpy).toHaveBeenCalledTimes(1);
    expect(getStoredToken()).toBe("tok-hydr-2");
    unmount();

    // Unmount cancellation guard: settling me() after unmount must not touch storage or crash
    let resolveLateMe!: (u: UserProfile) => void;
    let rejectLateMe!: (err: Error) => void;
    setStoredToken("tok-race-ok");
    window.localStorage.setItem("keep_me", "1");
    vi.spyOn(hostGridApi, "me").mockImplementationOnce(
      () => new Promise<UserProfile>((res) => { resolveLateMe = res; })
    );
    const r1 = render(
      <AuthProvider>
        <SessionProbe />
      </AuthProvider>
    );
    r1.unmount();
    await act(async () => {
      resolveLateMe(DEMO_USER);
      await Promise.resolve();
    });

    setStoredToken("tok-race-err");
    vi.spyOn(hostGridApi, "me").mockImplementationOnce(
      () => new Promise<UserProfile>((_res, rej) => { rejectLateMe = rej; })
    );
    const r2 = render(
      <AuthProvider>
        <SessionProbe />
      </AuthProvider>
    );
    r2.unmount();
    await act(async () => {
      rejectLateMe(new Error("401"));
      await Promise.resolve();
    });
    expect(window.localStorage.getItem("keep_me")).toBe("1");
  });

  it("retries transient non-401 refresh errors with bounded exponential backoff and skips retry on 401", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-29T15:00:00.000Z"));

    expect(REFRESH_RETRY_BASE_MS).toBe(15_000);
    expect(REFRESH_RETRY_MAX_MS).toBe(60_000);
    expect(MAX_REFRESH_RETRIES).toBe(4);
    expect(computeRefreshRetryDelayMs(0)).toBe(15_000);
    expect(computeRefreshRetryDelayMs(1)).toBe(15_000);
    expect(computeRefreshRetryDelayMs(2)).toBe(30_000);
    expect(computeRefreshRetryDelayMs(3)).toBe(60_000);
    expect(computeRefreshRetryDelayMs(4)).toBe(60_000);

    const recoveredResp: TokenResponse = {
      access_token: "tok-recovered",
      token_type: "bearer",
      expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
      user: { ...DEMO_USER },
    };
    const refreshSpy = vi
      .spyOn(hostGridApi, "refreshSession")
      .mockRejectedValueOnce(new Error("transient network error"))
      .mockResolvedValueOnce(recoveredResp);

    const { unmount } = render(
      <AuthProvider>
        <SessionProbe />
      </AuthProvider>
    );

    await act(async () => {
      screen.getByRole("button", { name: "seed" }).click();
    });

    // 1st attempt at 60s fails transiently -> retry scheduled at +15s
    await act(async () => {
      await vi.advanceTimersByTimeAsync(62_000);
    });
    expect(refreshSpy).toHaveBeenCalledTimes(1);
    expect(getStoredToken()).toBe("tok-initial");

    // Advance 16s -> retry fires and recovers session
    await act(async () => {
      await vi.advanceTimersByTimeAsync(16_000);
    });
    expect(refreshSpy).toHaveBeenCalledTimes(2);
    expect(getStoredToken()).toBe("tok-recovered");
    unmount();
    setStoredToken(null);

    // Bounded retry cap: stop retrying after MAX_REFRESH_RETRIES consecutive transient failures
    const capSpy = vi
      .spyOn(hostGridApi, "refreshSession")
      .mockRejectedValue(new Error("persistent 503"));
    const rCap = render(
      <AuthProvider>
        <SessionProbe />
      </AuthProvider>
    );
    await act(async () => {
      screen.getByRole("button", { name: "seed" }).click();
    });
    for (const stepMs of [62_000, 16_000, 31_000, 61_000, 61_000, 120_000]) {
      await act(async () => {
        window.dispatchEvent(new Event("keydown"));
        await vi.advanceTimersByTimeAsync(stepMs);
      });
    }
    expect(capSpy).toHaveBeenCalledTimes(1 + MAX_REFRESH_RETRIES);
    rCap.unmount();
    setStoredToken(null);

    // 401 ApiError must NOT trigger refresh retries
    const unauthSpy = vi
      .spyOn(hostGridApi, "refreshSession")
      .mockRejectedValue(new ApiError(401, "Session revoked"));
    const r401 = render(
      <AuthProvider>
        <SessionProbe />
      </AuthProvider>
    );
    await act(async () => {
      screen.getByRole("button", { name: "seed" }).click();
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(62_000);
      await vi.advanceTimersByTimeAsync(65_000);
    });
    expect(unauthSpy).toHaveBeenCalledTimes(1);
    r401.unmount();
  });

  it("computes refresh delays and role idle timeouts accurately across all edge inputs", () => {
    expect(IDLE_TIMEOUT_MS).toBe(15 * 60 * 1000);
    expect(PRIVILEGED_IDLE_TIMEOUT_MS).toBe(10 * 60 * 1000);
    expect(REFRESH_BEFORE_EXPIRY_MS).toBe(3 * 60 * 1000);
    expect(computeRefreshDelayMs(null)).toBe(10 * 60 * 1000);
    expect(resolveIdleTimeoutMs("admin")).toBe(PRIVILEGED_IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs("approver")).toBe(PRIVILEGED_IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs("operator")).toBe(IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs("viewer")).toBe(IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs(undefined)).toBe(IDLE_TIMEOUT_MS);
    expect(computeRefreshDelayMs("not-an-iso")).toBe(10 * 60 * 1000);
    expect(computeRefreshDelayMs(new Date(Date.now() + 10_000).toISOString())).toBe(30_000);
    const delay = computeRefreshDelayMs(new Date(Date.now() + 5 * 60 * 1000).toISOString());
    expect(delay).toBeGreaterThanOrEqual(115_000);
    expect(delay).toBeLessThanOrEqual(125_000);
  });

  it("throws when useAuth is called outside AuthProvider and purges storage via clearSession on me() failure", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    expect(() => render(<SessionProbe />)).toThrow(/useAuth must be used inside AuthProvider/);
    errSpy.mockRestore();

    setStoredToken("expired-tok");
    window.localStorage.setItem("stale_key", "stale_val");
    let rejectMe!: (err: Error) => void;
    vi.spyOn(hostGridApi, "me").mockImplementationOnce(
      () =>
        new Promise<UserProfile>((_res, rej) => {
          rejectMe = rej;
        })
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
    expect(window.localStorage.getItem("stale_key")).toBeNull();
  });

  it("handles 1-step login, 2-step MFA challenge, verifyMfa, activity clock reset, storage errors, and unmount cleanup", async () => {
    vi.useFakeTimers();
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
    const logoutSpy = vi
      .spyOn(hostGridApi, "logout")
      .mockResolvedValue({ status: "logged_out", revoked_at: "2026-12-29T12:00:00.000Z" });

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

    // Real user activity resets the idle timer so session stays alive past initial 15m
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10 * 60 * 1000);
      for (const ev of ["pointerdown", "keydown", "scroll", "touchstart", "focus"]) {
        window.dispatchEvent(new Event(ev));
      }
      await vi.advanceTimersByTimeAsync(10 * 60 * 1000);
    });
    expect(logoutSpy).not.toHaveBeenCalled();
    expect(screen.getByTestId("u2")).toHaveTextContent("operador");

    // Storage.clear failures during purgeClientStorage must not crash logout
    const clearStorageSpy = vi.spyOn(Storage.prototype, "clear").mockImplementation(() => {
      throw new Error("restricted storage");
    });
    await act(async () => {
      await ctxRef!.logout();
    });
    expect(screen.getByTestId("u2")).toHaveTextContent("anon");
    clearStorageSpy.mockRestore();

    // Re-seed and verify unmount cleanup removes activity listeners & clears interval
    await act(async () => {
      ctxRef!.applySession({
        access_token: "tok-cleanup",
        token_type: "bearer",
        expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
        user: DEMO_USER,
      });
    });
    const removeEvtSpy = vi.spyOn(window, "removeEventListener");
    const clearIntSpy = vi.spyOn(window, "clearInterval");
    unmount();
    expect(removeEvtSpy).toHaveBeenCalledWith("pointerdown", expect.any(Function));
    expect(removeEvtSpy).toHaveBeenCalledWith("keydown", expect.any(Function));
    expect(removeEvtSpy).toHaveBeenCalledWith("scroll", expect.any(Function));
    expect(removeEvtSpy).toHaveBeenCalledWith("touchstart", expect.any(Function));
    expect(removeEvtSpy).toHaveBeenCalledWith("focus", expect.any(Function));
    expect(clearIntSpy).toHaveBeenCalled();
  });
});
