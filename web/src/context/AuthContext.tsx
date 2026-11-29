import {
  createContext,
  useCallback,
  useContext,
  useEffect,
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

interface AuthContextValue {
  readonly user: UserProfile | null;
  readonly loading: boolean;
  readonly login: (username: string, password: string) => Promise<MfaChallengeResponse | null>;
  readonly verifyMfa: (challengeToken: string, code: string) => Promise<void>;
  readonly logout: () => void;
  readonly applySession: (resp: TokenResponse) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { readonly children: ReactNode }) {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [loading, setLoading] = useState<boolean>(true);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setLoading(false);
      return;
    }
    hostGridApi
      .me()
      .then((profile) => setUser(profile))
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
      setStoredToken(resp.access_token);
      setUser(resp.user);
      return null;
    },
    []
  );

  const verifyMfa = useCallback(async (challengeToken: string, code: string) => {
    const resp = await hostGridApi.verifyMfaLogin(challengeToken, code);
    setStoredToken(resp.access_token);
    setUser(resp.user);
  }, []);

  const clearSession = useCallback(() => {
    setStoredToken(null);
    setUser(null);
  }, []);

  const logout = useCallback(() => {
    const token = getStoredToken();
    if (token) {
      void hostGridApi.logout().catch(() => undefined);
    }
    clearSession();
  }, [clearSession]);

  const applySession = useCallback((resp: TokenResponse) => {
    setStoredToken(resp.access_token);
    setUser(resp.user);
  }, []);

  useEffect(() => {
    registerUnauthorizedHandler(clearSession);
    return () => registerUnauthorizedHandler(null);
  }, [clearSession]);

  return (
    <AuthContext.Provider value={{ user, loading, login, verifyMfa, logout, applySession }}>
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
