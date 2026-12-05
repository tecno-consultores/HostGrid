import { useState, type FormEvent } from "react";
import { KeyRound, ShieldCheck } from "lucide-react";
import { ApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";
import type { MfaChallengeResponse } from "../types/api";

export function LoginPage() {
  const { login, verifyMfa, idleNotice, clearIdleNotice } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [mfaChallenge, setMfaChallenge] = useState<MfaChallengeResponse | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    clearIdleNotice();
    setError(null);
    setSubmitting(true);
    try {
      const challenge = await login(username.trim(), password);
      if (challenge) {
        setMfaChallenge(challenge);
        setMfaCode("");
        setUseRecovery(false);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "No fue posible autenticar la sesión.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleMfaSubmit = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    if (!mfaChallenge) return;
    setError(null);
    setSubmitting(true);
    try {
      await verifyMfa(mfaChallenge.challenge_token, mfaCode.trim());
    } catch (err) {
      setError(
        err instanceof ApiError ? err.detail : "Código TOTP o de recuperación inválido."
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main
      id="main-content"
      className="flex min-h-screen items-center justify-center bg-[#090e1a] px-4"
    >
      <div className="w-full max-w-md rounded-md border border-slate-800 bg-[#0f172a] p-6 shadow-xl">
        <div className="mb-6 flex items-center gap-2.5">
          <ShieldCheck className="h-7 w-7 text-sky-400" aria-hidden="true" />
          <div>
            <h1 className="text-lg font-semibold text-slate-50">HostGrid Control Plane</h1>
            <p className="text-xs text-slate-400">
              Auditoría Linux Offline-First, CVEs Distro-Aware y Deriva
            </p>
          </div>
        </div>

        {idleNotice && !mfaChallenge && (
          <div
            role="alert"
            className="mb-4 rounded-md border border-amber-700 bg-amber-950 px-3 py-2 text-xs text-amber-200"
          >
            {idleNotice}
          </div>
        )}

        {mfaChallenge ? (
          <form method="post" onSubmit={(e) => void handleMfaSubmit(e)} className="space-y-4">
            <div className="flex items-center gap-2 rounded border border-sky-800 bg-sky-950/60 px-3 py-2 text-xs text-sky-200">
              <KeyRound className="h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
              <span>
                Verificación MFA TOTP requerida para{" "}
                <strong className="font-mono">{mfaChallenge.username}</strong>
              </span>
            </div>

            <div>
              <label htmlFor="hg-mfa-code" className="mb-1 block text-xs font-medium text-slate-300">
                {useRecovery ? "Código de recuperación de un solo uso" : "Código de verificación (6 dígitos)"}
              </label>
              <p id="hg-mfa-hint" className="mb-2 text-[11px] text-slate-400">
                {useRecovery
                  ? "Ingresa uno de tus códigos XXXX-XXXX-XXXX-XXXX generados al activar MFA."
                  : "Ingresa el código de 6 dígitos generado por tu aplicación autenticadora TOTP."}
              </p>
              <input
                id="hg-mfa-code"
                name="otp"
                type="text"
                inputMode={useRecovery ? "text" : "numeric"}
                autoComplete="one-time-code"
                pattern={useRecovery ? undefined : "\\d{6}"}
                maxLength={useRecovery ? 32 : 6}
                aria-describedby="hg-mfa-hint"
                required
                autoFocus
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder={useRecovery ? "XXXX-XXXX-XXXX-XXXX" : "123456"}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-base tracking-[0.25em] text-slate-100 placeholder-slate-500 focus:border-sky-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              />
            </div>

            {error && (
              <div
                role="alert"
                className="rounded-md border border-red-800 bg-red-950 px-3 py-2 text-xs text-red-200"
              >
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-md bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300"
            >
              {submitting ? "Verificando..." : "Verificar código MFA"}
            </button>

            <div className="flex items-center justify-between text-xs">
              <button
                type="button"
                onClick={() => {
                  setUseRecovery((prev) => !prev);
                  setMfaCode("");
                  setError(null);
                }}
                className="min-h-6 text-sky-300 hover:underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              >
                {useRecovery ? "Usar código TOTP de 6 dígitos" : "Usar código de recuperación"}
              </button>
              <button
                type="button"
                onClick={() => {
                  setMfaChallenge(null);
                  setMfaCode("");
                  setError(null);
                }}
                className="min-h-6 text-slate-400 hover:text-slate-200 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              >
                Volver al login
              </button>
            </div>
          </form>
        ) : (
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            <div>
              <label htmlFor="hg-username" className="mb-1 block text-xs font-medium text-slate-300">
                Usuario
              </label>
              <input
                id="hg-username"
                name="username"
                type="text"
                autoComplete="username"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-sky-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                placeholder="operador"
              />
            </div>

            <div>
              <label htmlFor="hg-password" className="mb-1 block text-xs font-medium text-slate-300">
                Contraseña
              </label>
              <input
                id="hg-password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-sky-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                placeholder="••••••••••••"
              />
            </div>

            {error && (
              <div
                role="alert"
                className="rounded-md border border-red-800 bg-red-950 px-3 py-2 text-xs text-red-200"
              >
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-md bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300"
            >
              {submitting ? "Autenticando..." : "Iniciar sesión"}
            </button>
          </form>
        )}
      </div>
    </main>
  );
}
