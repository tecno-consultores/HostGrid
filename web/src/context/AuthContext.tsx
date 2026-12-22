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
  getStoredToken,
  hostGridApi,
  registerUnauthorizedHandler,
  setStoredToken,
} from "../api/client";
import type { MfaChallengeResponse, TokenResponse, UserProfile } from "../types/api";

export const IDLE_TIMEOUT_MS = 15 * 60 * 1000;
export const PRIVILEGED_IDLE_TIMEOUT_MS = 10 * 60 * 1000;
export const REFRESH_BEFORE_EXPIRY_MS = 3 * 60 * 1000;
const FALLBACK_REFRESH_INTERVAL_MS = 10 * 60 * 1000;
const MIN_REFRESH_DELAY_MS = 30 * 1000;
const IDLE_CHECK_INTERVAL_MS = 15 * 1000;

export function resolveIdleTimeoutMs(role: string | undefined): number {
  return role === "admin" || role === "approver" ? PRIVILEGED_IDLE_TIMEOUT_MS : IDLE_TIMEOUT_MS;
}

function purgeClientStorage(): void {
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
  if (typeof window !== "undefined" && "caches" in window && window.caches?.keys) {
    void window.caches
      .keys()
      .then((keys) => Promise.all(keys.map((key) => window.caches.delete(key))))
      .catch(() => undefined);
  }
}

interface AuthContextValue {
  readonly user: UserProfile | null;
  readonly loading: boolean;
  readonly idleNotice: string | null;
  readonly clearIdleNotice: () => void;
  readonly login: (username: string, password: string) => Promise<MfaChallengeResponse | null>;
  readonly verifyMfa: (challengeToken: string, code: string) => Promise<void>;
  readonly logout: () => void;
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
  const lastActivityRef = useRef<number>(Date.now());

  const clearIdleNotice = useCallback(() => {
    setIdleNotice(null);
  }, []);

  const clearSession = useCallback(() => {
    setStoredToken(null);
    purgeClientStorage();
    setUser(null);
    setExpiresAt(null);
  }, []);

  const logout = useCallback(() => {
    const token = getStoredToken();
    if (token) {
      // Initiate server-side revocation synchronously before clearing client storage.
      void hostGridApi.logout().catch(() => undefined);
    }
    clearSession();
  }, [clearSession]);

  const applySession = useCallback((resp: TokenResponse) => {
    lastActivityRef.current = Date.now();
    setIdleNotice(null);
    setStoredToken(resp.access_token);
    setExpiresAt(resp.expires_at ?? null);
    setUser(resp.user);
  }, []);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setLoading(false);
      return;
    }
    hostGridApi
      .me()
      .then((profile) => {
        lastActivityRef.current = Date.now();
        setUser(profile);
      })
      .catch(() => {
        setStoredToken(null);
        setUser(null);
      })
      .finally(() => setLoading(false));
  }, []);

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
    registerUnauthorizedHandler(clearSession);
    return () => registerUnauthorizedHandler(null);
  }, [clearSession]);

  // STIG V6R5: Track user activity & enforce automatic 15-minute idle session termination
  useEffect(() => {
    if (!user) return undefined;
    lastActivityRef.current = Date.now();

    const markActive = () => {
      lastActivityRef.current = Date.now();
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

    const timeoutMs = resolveIdleTimeoutMs(user.role);
    const timeoutMin = Math.round(timeoutMs / 60000);
    const idleInterval = window.setInterval(() => {
      if (Date.now() - lastActivityRef.current >= timeoutMs) {
        setIdleNotice(
          `Sesión cerrada automáticamente tras ${timeoutMin} minutos de inactividad (DISA STIG).`
        );
        logout();
      }
    }, IDLE_CHECK_INTERVAL_MS);

    return () => {
      for (const ev of events) {
        window.removeEventListener(ev, markActive);
      }
      window.clearInterval(idleInterval);
    };
  }, [user, logout]);

  // Sliding JWT session refresh while user remains active within the STIG 15m idle window
  useEffect(() => {
    if (!user) return undefined;
    let cancelled = false;
    const delayMs = computeRefreshDelayMs(expiresAt);

    const timeoutMs = resolveIdleTimeoutMs(user.role);
    const timerId = window.setTimeout(() => {
      if (cancelled) return;
      if (Date.now() - lastActivityRef.current >= timeoutMs) {
        return;
      }
      void hostGridApi
        .refreshSession()
        .then((refreshed) => {
          if (!cancelled) {
            setStoredToken(refreshed.access_token);
            setExpiresAt(refreshed.expires_at ?? null);
            setUser(refreshed.user);
          }
        })
        .catch(() => {
          // 401 is handled by registerUnauthorizedHandler; transient network errors retry on next expiry cycle.
        });
    }, delayMs);

    return () => {
      cancelled = true;
      window.clearTimeout(timerId);
    };
  }, [user, expiresAt]);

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
