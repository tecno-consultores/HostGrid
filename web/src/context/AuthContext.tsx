// SPDX-License-Identifier: GPL-3.0-only

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  ApiError,
  getStoredToken,
  hostGridApi,
  registerUnauthorizedHandler,
  setStoredToken,
} from "../api/client";
import type { MfaChallengeResponse, TokenResponse, UserProfile } from "../types/api";

export const IDLE_TIMEOUT_MS = 15 * 60 * 1000;
export const PRIVILEGED_IDLE_TIMEOUT_MS = 10 * 60 * 1000;
export const REFRESH_BEFORE_EXPIRY_MS = 3 * 60 * 1000;
export const REFRESH_RETRY_BASE_MS = 15 * 1000;
export const REFRESH_RETRY_MAX_MS = 60 * 1000;
export const MAX_REFRESH_RETRIES = 4;
const FALLBACK_REFRESH_INTERVAL_MS = 10 * 60 * 1000;
const MIN_REFRESH_DELAY_MS = 30 * 1000;
const IDLE_CHECK_INTERVAL_MS = 15 * 1000;

export function resolveIdleTimeoutMs(role: string | undefined): number {
  return role === "admin" || role === "approver" ? PRIVILEGED_IDLE_TIMEOUT_MS : IDLE_TIMEOUT_MS;
}

export function decodeJwtExpiresAtIso(token: string): string | null {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[1]) {
    return null;
  }
  try {
    const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padLen = (4 - (base64.length % 4)) % 4;
    const padded = base64 + "=".repeat(padLen);
    const parsed: unknown = JSON.parse(globalThis.atob(padded));
    if (!parsed || typeof parsed !== "object") {
      return null;
    }
    const exp = (parsed as { exp?: unknown }).exp;
    if (typeof exp !== "number" || !Number.isFinite(exp) || exp <= 0) {
      return null;
    }
    return new Date(exp * 1000).toISOString();
  } catch {
    return null;
  }
}

export function computeRefreshRetryDelayMs(retryCount: number): number {
  return Math.min(REFRESH_RETRY_MAX_MS, REFRESH_RETRY_BASE_MS * 2 ** Math.max(0, retryCount - 1));
}

async function purgeClientStorage(): Promise<void> {
  try {
    window.sessionStorage.clear();
  } catch {
    // ignore storage errors in restricted contexts
  }
  try {
    window.localStorage.clear();
  } catch {
    // ignore storage errors in restricted contexts
  }
  if ("caches" in window && window.caches?.keys) {
    try {
      const keys = await window.caches.keys();
      await Promise.allSettled(keys.map((key) => window.caches.delete(key)));
    } catch {
      // ignore CacheStorage errors in restricted contexts
    }
  }
}

interface AuthContextValue {
  readonly user: UserProfile | null;
  readonly loading: boolean;
  readonly idleNotice: string | null;
  readonly clearIdleNotice: () => void;
  readonly login: (username: string, password: string) => Promise<MfaChallengeResponse | null>;
  readonly verifyMfa: (challengeToken: string, code: string) => Promise<void>;
  readonly logout: () => Promise<void>;
  readonly applySession: (resp: TokenResponse) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function computeRefreshDelayMs(expiresAtIso: string | null): number {
  if (!expiresAtIso) {
    return FALLBACK_REFRESH_INTERVAL_MS;
  }
  const expiresMs = Date.parse(expiresAtIso);
  if (!Number.isFinite(expiresMs)) {
    return FALLBACK_REFRESH_INTERVAL_MS;
  }
  return Math.max(MIN_REFRESH_DELAY_MS, expiresMs - Date.now() - REFRESH_BEFORE_EXPIRY_MS);
}

export function AuthProvider({ children }: { readonly children: ReactNode }) {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [expiresAt, setExpiresAt] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [idleNotice, setIdleNotice] = useState<string | null>(null);
  const [refreshRetryTick, setRefreshRetryTick] = useState<number>(0);
  const lastActivityRef = useRef<number>(Date.now());
  const activeSessionKeyRef = useRef<string | null>(null);
  const logoutInFlightRef = useRef<Promise<void> | null>(null);
  const sessionGenRef = useRef<number>(0);

  const userId = user?.id;
  const userRole = user?.role;

  const clearIdleNotice = useCallback(() => {
    setIdleNotice(null);
  }, []);

  const clearSession = useCallback((): Promise<void> => {
    sessionGenRef.current += 1;
    setStoredToken(null);
    activeSessionKeyRef.current = null;
    setRefreshRetryTick(0);
    setUser(null);
    setExpiresAt(null);
    return purgeClientStorage();
  }, []);

  const logout = useCallback(async (): Promise<void> => {
    if (logoutInFlightRef.current) {
      return logoutInFlightRef.current;
    }
    const pending = (async () => {
      const token = getStoredToken();
      try {
        if (token) {
          // REQ-007: Await server-side revocation before purging browser storage.
          await hostGridApi.logout();
        }
      } catch {
        // Always purge client storage even if server revocation fails.
      } finally {
        await clearSession();
        logoutInFlightRef.current = null;
      }
    })();
    logoutInFlightRef.current = pending;
    return pending;
  }, [clearSession]);

  const applySession = useCallback((resp: TokenResponse) => {
    sessionGenRef.current += 1;
    lastActivityRef.current = Date.now();
    activeSessionKeyRef.current = `${resp.user.id}:${resp.user.role}`;
    setIdleNotice(null);
    setRefreshRetryTick(0);
    setStoredToken(resp.access_token);
    setExpiresAt(resp.expires_at ?? null);
    setUser(resp.user);
  }, []);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setLoading(false);
      return undefined;
    }
    let cancelled = false;
    hostGridApi
      .me()
      .then((profile) => {
        if (cancelled) return;
        lastActivityRef.current = Date.now();
        setExpiresAt(decodeJwtExpiresAtIso(token));
        setUser(profile);
      })
      .catch(() => {
        if (cancelled) return;
        clearSession();
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [clearSession]);

  const login = useCallback(
    async (username: string, password: string): Promise<MfaChallengeResponse | null> => {
      const resp = await hostGridApi.login(username, password);
      if ("mfa_required" in resp && resp.mfa_required === true) {
        return resp;
      }
      applySession(resp);
      return null;
    },
    [applySession]
  );

  const verifyMfa = useCallback(
    async (challengeToken: string, code: string) => {
      const resp = await hostGridApi.verifyMfaLogin(challengeToken, code);
      applySession(resp);
    },
    [applySession]
  );

  useEffect(() => {
    registerUnauthorizedHandler(() => {
      void clearSession();
    });
    return () => registerUnauthorizedHandler(null);
  }, [clearSession]);

  // STIG V6R5 (REQ-007): Track user activity & enforce automatic 10-minute privileged / 15-minute standard idle session termination.
  // Keyed on userId (user?.id) & userRole (user?.role) instead of the user object so sliding JWT refreshes never reset lastActivityRef.
  useEffect(() => {
    if (!userId) {
      activeSessionKeyRef.current = null;
      return undefined;
    }
    const sessionKey = `${userId}:${userRole}`;
    if (activeSessionKeyRef.current !== sessionKey) {
      activeSessionKeyRef.current = sessionKey;
      lastActivityRef.current = Date.now();
    }

    const timeoutMs = resolveIdleTimeoutMs(userRole);
    const timeoutMin = Math.round(timeoutMs / 60000);
    const enforceIdleLimit = (): boolean => {
      if (Date.now() - lastActivityRef.current >= timeoutMs) {
        setIdleNotice(
          `Sesión cerrada automáticamente tras ${timeoutMin} minutos de inactividad (DISA STIG).`
        );
        void logout();
        return true;
      }
      return false;
    };

    const markActive = () => {
      if (enforceIdleLimit()) return;
      lastActivityRef.current = Date.now();
    };
    const handleVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        enforceIdleLimit();
      }
    };
    const events: readonly (keyof WindowEventMap)[] = [
      "pointerdown",
      "keydown",
      "scroll",
      "touchstart",
      "focus",
    ];
    for (const ev of events) {
      window.addEventListener(ev, markActive, { passive: true });
    }
    document.addEventListener("visibilitychange", handleVisibilityChange);

    const idleInterval = window.setInterval(() => {
      enforceIdleLimit();
    }, IDLE_CHECK_INTERVAL_MS);

    return () => {
      for (const ev of events) {
        window.removeEventListener(ev, markActive);
      }
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      window.clearInterval(idleInterval);
    };
  }, [userId, userRole, logout]);

  // Sliding JWT session refresh while user remains active within the STIG 10-minute privileged / 15-minute standard idle window
  useEffect(() => {
    if (!userId) return undefined;
    let cancelled = false;
    const gen = sessionGenRef.current;
    const delayMs =
      refreshRetryTick > 0
        ? computeRefreshRetryDelayMs(refreshRetryTick)
        : computeRefreshDelayMs(expiresAt);

    const timeoutMs = resolveIdleTimeoutMs(userRole);
    const timerId = window.setTimeout(() => {
      if (cancelled || logoutInFlightRef.current || gen !== sessionGenRef.current) return;
      if (Date.now() - lastActivityRef.current >= timeoutMs) {
        return;
      }
      void hostGridApi
        .refreshSession()
        .then((refreshed) => {
          if (cancelled || logoutInFlightRef.current || gen !== sessionGenRef.current) return;
          setRefreshRetryTick(0);
          setStoredToken(refreshed.access_token);
          setExpiresAt(refreshed.expires_at ?? null);
          setUser(refreshed.user);
        })
        .catch((err: unknown) => {
          if (cancelled || logoutInFlightRef.current || gen !== sessionGenRef.current) return;
          if (err instanceof ApiError && err.status === 401) {
            return;
          }
          setRefreshRetryTick((prev) => (prev < MAX_REFRESH_RETRIES ? prev + 1 : prev));
        });
    }, delayMs);

    return () => {
      cancelled = true;
      window.clearTimeout(timerId);
    };
  }, [userId, userRole, expiresAt, refreshRetryTick]);

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        idleNotice,
        clearIdleNotice,
        login,
        verifyMfa,
        logout,
        applySession,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
