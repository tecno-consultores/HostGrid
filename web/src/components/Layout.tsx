// SPDX-License-Identifier: GPL-3.0-only

import { useRef, useState, type FormEvent, type ReactNode } from "react";
import { NavLink } from "react-router-dom";
import {
  Activity,
  ClipboardCheck,
  Eye,
  EyeOff,
  KeyRound,
  LogOut,
  Search,
  Server,
  Settings,
  ShieldCheck,
  UploadCloud,
} from "lucide-react";
import { version as APP_VERSION } from "../../package.json";
import { ApiError, hostGridApi } from "../api/client";
import { useAuth } from "../context/AuthContext";
import type { AuditVerifyResponse, MfaEnrollResponse } from "../types/api";
import { closeModalDialog, openModalDialog } from "../utils/dialog";
import { QrCodeSvg } from "./QrCodeSvg";

export function Layout({ children }: { readonly children: ReactNode }) {
  const { user, logout, applySession } = useAuth();
  const [wormState, setWormState] = useState<AuditVerifyResponse | null>(null);
  const [wormError, setWormError] = useState<boolean>(false);
  const [verifying, setVerifying] = useState<boolean>(false);

  const pwDialogRef = useRef<HTMLDialogElement | null>(null);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [showPasswords, setShowPasswords] = useState(false);
  const [pwSaving, setPwSaving] = useState(false);
  const [pwError, setPwError] = useState<string | null>(null);
  const [pwNotice, setPwNotice] = useState<string | null>(null);

  const mfaDialogRef = useRef<HTMLDialogElement | null>(null);
  const [mfaBundle, setMfaBundle] = useState<MfaEnrollResponse | null>(null);
  const [mfaOtp, setMfaOtp] = useState("");
  const [mfaRegenCode, setMfaRegenCode] = useState("");
  const [mfaDisablePassword, setMfaDisablePassword] = useState("");
  const [mfaRecoveryCodes, setMfaRecoveryCodes] = useState<readonly string[]>([]);
  const [mfaBusy, setMfaBusy] = useState(false);
  const [mfaError, setMfaError] = useState<string | null>(null);
  const [mfaNotice, setMfaNotice] = useState<string | null>(null);

  const wipeMfaSecrets = () => {
    setMfaBundle(null);
    setMfaOtp("");
    setMfaRegenCode("");
    setMfaDisablePassword("");
    setMfaRecoveryCodes([]);
    setMfaError(null);
    setMfaNotice(null);
  };

  const wipePasswordSecrets = () => {
    setCurrentPassword("");
    setNewPassword("");
    setShowPasswords(false);
    setPwError(null);
    setPwNotice(null);
  };

  const openMfaDialog = () => {
    wipeMfaSecrets();
    openModalDialog(mfaDialogRef.current);
  };

  const closeMfaDialog = () => {
    wipeMfaSecrets();
    closeModalDialog(mfaDialogRef.current);
  };

  const handleGenerateTotpSecret = async () => {
    setMfaError(null);
    setMfaNotice(null);
    setMfaBusy(true);
    try {
      const res = await hostGridApi.enrollMfa();
      setMfaBundle(res);
    } catch (err) {
      setMfaError(err instanceof ApiError ? err.detail : "Error iniciando enrolamiento MFA.");
    } finally {
      setMfaBusy(false);
    }
  };

  const handleConfirmMfa = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    setMfaError(null);
    setMfaBusy(true);
    try {
      const res = await hostGridApi.confirmMfa(mfaOtp.trim());
      applySession(res.session);
      setMfaRecoveryCodes(res.recovery_codes);
      setMfaBundle(null);
      setMfaOtp("");
      setMfaNotice("MFA TOTP activado. Guarda estos códigos de recuperación en un lugar seguro.");
    } catch (err) {
      setMfaError(err instanceof ApiError ? err.detail : "Código TOTP inválido.");
    } finally {
      setMfaBusy(false);
    }
  };

  const handleRegenerateRecoveryCodes = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    setMfaError(null);
    setMfaNotice(null);
    const code = mfaRegenCode.trim();
    if (!code) {
      setMfaError("Ingresa un código TOTP o de recuperación para regenerar códigos.");
      return;
    }
    setMfaBusy(true);
    try {
      const res = await hostGridApi.regenerateRecoveryCodes(code);
      applySession(res.session);
      setMfaRecoveryCodes(res.recovery_codes);
      setMfaRegenCode("");
      setMfaNotice("Códigos de recuperación regenerados. Los anteriores fueron invalidados.");
    } catch (err) {
      setMfaError(
        err instanceof ApiError ? err.detail : "Error regenerando códigos de recuperación."
      );
    } finally {
      setMfaBusy(false);
    }
  };

  const handleDisableMfa = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    setMfaError(null);
    setMfaBusy(true);
    try {
      const session = await hostGridApi.disableMfa(mfaDisablePassword, mfaOtp.trim());
      applySession(session);
      setMfaDisablePassword("");
      setMfaOtp("");
      setMfaNotice("MFA TOTP desactivado y sesiones previas revocadas.");
    } catch (err) {
      setMfaError(err instanceof ApiError ? err.detail : "No se pudo desactivar MFA.");
    } finally {
      setMfaBusy(false);
    }
  };

  const openChangePassword = () => {
    wipePasswordSecrets();
    openModalDialog(pwDialogRef.current);
  };

  const closeChangePassword = () => {
    wipePasswordSecrets();
    closeModalDialog(pwDialogRef.current);
  };

  const handleChangePassword = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    setPwError(null);
    setPwNotice(null);
    if (newPassword.length < 15) {
      setPwError("La nueva contraseña debe tener al menos 15 caracteres (DISA STIG).");
      return;
    }
    setPwSaving(true);
    try {
      const resp = await hostGridApi.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      applySession(resp);
      setCurrentPassword("");
      setNewPassword("");
      setPwNotice("Contraseña actualizada y sesiones previas revocadas.");
    } catch (err) {
      setPwError(err instanceof ApiError ? err.detail : "Error actualizando contraseña.");
    } finally {
      setPwSaving(false);
    }
  };

  const handleVerifyWorm = async () => {
    setVerifying(true);
    setWormError(false);
    try {
      const res = await hostGridApi.verifyWormAudit();
      setWormState(res);
    } catch {
      setWormError(true);
    } finally {
      setVerifying(false);
    }
  };

  const wormLabel = verifying
    ? "Verificando WORM..."
    : wormError
      ? "Error WORM"
      : wormState === null
        ? "Verificar WORM"
        : wormState.valid
          ? `WORM OK (${wormState.checked_records})`
          : `WORM ROTO (#${wormState.broken_at_seq_num})`;

  const navClass = ({ isActive }: { isActive: boolean }) =>
    `inline-flex min-h-8 pointer-coarse:min-h-[44px] items-center gap-2 rounded-md px-3 py-1.5 text-sm font-medium transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400 ${
      isActive
        ? "bg-slate-800 text-sky-300 border border-slate-700"
        : "text-slate-300 hover:bg-slate-900 hover:text-slate-100 border border-transparent"
    }`;

  return (
    <div className="flex min-h-screen flex-col bg-[#090e1a] text-slate-100">
      <a href="#main-content" className="hg-skip-link">
        Saltar al contenido principal
      </a>

      <header className="sticky top-0 z-30 border-b border-slate-800 bg-[#0f172a]">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-4">
            <NavLink
              to="/"
              className="flex items-center gap-2 font-semibold tracking-tight text-slate-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            >
              <ShieldCheck className="h-5 w-5 text-sky-400" aria-hidden="true" />
              <span>HostGrid</span>
              <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                v{APP_VERSION}
              </span>
            </NavLink>

            <nav aria-label="Navegación principal" className="flex flex-wrap items-center gap-1">
              <NavLink to="/" end className={navClass}>
                <Server className="h-4 w-4" aria-hidden="true" />
                <span>Flota</span>
              </NavLink>
              <NavLink to="/cves" className={navClass}>
                <Search className="h-4 w-4" aria-hidden="true" />
                <span>Búsqueda CVE</span>
              </NavLink>
              <NavLink to="/import" className={navClass}>
                <UploadCloud className="h-4 w-4" aria-hidden="true" />
                <span>Importar Air-Gapped</span>
              </NavLink>
              <NavLink to="/governance" className={navClass}>
                <ClipboardCheck className="h-4 w-4" aria-hidden="true" />
                <span>Gobernanza</span>
              </NavLink>
              <NavLink to="/telemetry" className={navClass}>
                <Activity className="h-4 w-4" aria-hidden="true" />
                <span>Telemetría</span>
              </NavLink>
              {(user?.role === "operator" || user?.role === "admin") && (
                <NavLink to="/operations" className={navClass}>
                  <Settings className="h-4 w-4" aria-hidden="true" />
                  <span>Operaciones</span>
                </NavLink>
              )}
            </nav>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => void handleVerifyWorm()}
              disabled={verifying}
              className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            >
              <span aria-hidden="true">
                {wormError ? "!" : wormState === null ? "○" : wormState.valid ? "✓" : "✕"}
              </span>
              <span aria-live="polite">{wormLabel}</span>
            </button>

            {user && (
              <div className="flex flex-wrap items-center gap-2 border-l border-slate-700 pl-3 text-xs">
                <span className="font-medium text-slate-200">{user.username}</span>
                <span className="rounded border border-sky-800 bg-sky-950 px-1.5 py-0.5 font-mono uppercase text-sky-200">
                  {user.role}
                </span>
                <button
                  type="button"
                  onClick={openMfaDialog}
                  className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                >
                  <ShieldCheck className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                  <span>{user.mfa_enabled ? "MFA ON" : "Activar MFA"}</span>
                </button>
                <button
                  type="button"
                  onClick={openChangePassword}
                  className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                >
                  <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Cambiar contraseña</span>
                </button>
                <button
                  type="button"
                  onClick={() => void logout()}
                  aria-label="Cerrar sesión"
                  className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                >
                  <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Salir</span>
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      <dialog
        ref={pwDialogRef}
        onClose={wipePasswordSecrets}
        aria-labelledby="change-pw-title"
        className="w-full max-w-md rounded-lg border border-slate-700 bg-[#0f172a] p-5 text-slate-100 shadow-xl"
      >
        <h2 id="change-pw-title" className="text-base font-semibold text-slate-50">
          Cambiar contraseña
        </h2>
        <p className="mt-1 text-xs text-slate-400">
          Al actualizar tu contraseña se invalidarán tus sesiones JWT anteriores (DISA STIG mín. 15 caracteres).
        </p>

        <form method="post" onSubmit={(e) => void handleChangePassword(e)} className="mt-4 space-y-3">
          {pwError && (
            <div role="alert" className="rounded border border-red-800 bg-red-950 p-2.5 text-xs text-red-200">
              {pwError}
            </div>
          )}
          {pwNotice && (
            <div role="status" className="rounded border border-emerald-800 bg-emerald-950 p-2.5 text-xs text-emerald-200">
              {pwNotice}
            </div>
          )}

          <div>
            <label htmlFor="self-current-password" className="mb-1 block text-xs font-medium text-slate-300">
              Contraseña actual
            </label>
            <input
              id="self-current-password"
              name="current_password"
              type={showPasswords ? "text" : "password"}
              autoComplete="current-password"
              required
              autoFocus
              data-autofocus=""
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            />
          </div>

          <div>
            <div className="mb-1 flex items-center justify-between">
              <label htmlFor="self-new-password" className="block text-xs font-medium text-slate-300">
                Nueva contraseña (mín. 15 caracteres)
              </label>
              <button
                type="button"
                aria-pressed={showPasswords}
                onClick={() => setShowPasswords((prev) => !prev)}
                className="inline-flex min-h-6 min-w-6 items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-sky-300 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              >
                {showPasswords ? (
                  <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>{showPasswords ? "Ocultar" : "Mostrar"}</span>
              </button>
            </div>
            <input
              id="self-new-password"
              name="new_password"
              type={showPasswords ? "text" : "password"}
              autoComplete="new-password"
              minLength={15}
              required
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={closeChangePassword}
              className="min-h-7 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            >
              Cerrar
            </button>
            <button
              type="submit"
              disabled={pwSaving}
              className="min-h-7 rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            >
              {pwSaving ? "Guardando..." : "Actualizar contraseña"}
            </button>
          </div>
        </form>
      </dialog>

      <dialog
        ref={mfaDialogRef}
        onClose={wipeMfaSecrets}
        aria-labelledby="mfa-dialog-title"
        className="w-full max-w-md rounded-lg border border-slate-700 bg-[#0f172a] p-5 text-slate-100 shadow-xl"
      >
        <h2 id="mfa-dialog-title" className="text-base font-semibold text-slate-50">
          {user?.mfa_enabled ? "Gestionar MFA TOTP (Activo)" : "Configurar MFA TOTP (RFC 6238)"}
        </h2>
        <p className="mt-1 text-xs text-slate-400">
          El secreto TOTP se protege cifrado en el Vault AES-256-GCM del Control Plane.
        </p>

        <div className="mt-4 space-y-3">
          {mfaError && (
            <div role="alert" className="rounded border border-red-800 bg-red-950 p-2.5 text-xs text-red-200">
              {mfaError}
            </div>
          )}
          {mfaNotice && (
            <div role="status" className="rounded border border-emerald-800 bg-emerald-950 p-2.5 text-xs text-emerald-200">
              {mfaNotice}
            </div>
          )}

          {mfaRecoveryCodes.length > 0 && (
            <div className="rounded border border-amber-700 bg-amber-950/60 p-3 text-xs">
              <p className="font-semibold text-amber-200">Códigos de recuperación (un solo uso):</p>
              <ul className="mt-2 grid grid-cols-2 gap-1 font-mono text-[11px] text-slate-100">
                {mfaRecoveryCodes.map((rc) => (
                  <li key={rc}>{rc}</li>
                ))}
              </ul>
            </div>
          )}

          {user?.mfa_enabled && mfaRecoveryCodes.length === 0 && (
            <div className="space-y-4">
              <form
                method="post"
                onSubmit={(e) => void handleRegenerateRecoveryCodes(e)}
                className="space-y-2 rounded border border-slate-800 bg-slate-950/70 p-3"
              >
                <p className="text-xs font-semibold text-slate-100">
                  Regenerar códigos de recuperación
                </p>
                <div>
                  <label htmlFor="mfa-regen-code" className="mb-1 block text-[11px] text-slate-300">
                    Código Step-Up para regenerar códigos
                  </label>
                  <input
                    id="mfa-regen-code"
                    type="text"
                    inputMode="text"
                    autoComplete="one-time-code"
                    maxLength={24}
                    required
                    value={mfaRegenCode}
                    onChange={(e) => setMfaRegenCode(e.target.value)}
                    placeholder="123456 o XXXX-XXXX-XXXX-XXXX"
                    className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                  />
                </div>
                <button
                  type="submit"
                  disabled={mfaBusy}
                  className="min-h-7 rounded border border-sky-700 bg-sky-950 px-3 py-1.5 text-xs font-semibold text-sky-200 hover:bg-sky-900 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                >
                  {mfaBusy ? "Regenerando..." : "Regenerar códigos de recuperación"}
                </button>
              </form>

              <form method="post" onSubmit={(e) => void handleDisableMfa(e)} className="space-y-3">
                <div>
                  <label htmlFor="mfa-disable-pw" className="mb-1 block text-xs font-medium text-slate-300">
                    Contraseña actual
                  </label>
                  <input
                    id="mfa-disable-pw"
                    type="password"
                    autoComplete="current-password"
                    required
                    value={mfaDisablePassword}
                    onChange={(e) => setMfaDisablePassword(e.target.value)}
                    className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                  />
                </div>
                <div>
                  <label htmlFor="mfa-disable-code" className="mb-1 block text-xs font-medium text-slate-300">
                    Código TOTP o de recuperación
                  </label>
                  <p id="mfa-disable-hint" className="mb-1.5 text-[11px] text-slate-400">
                    Ingresa tu código de 6 dígitos TOTP o un código de recuperación para desactivar MFA.
                  </p>
                  <input
                    id="mfa-disable-code"
                    type="text"
                    inputMode="text"
                    autoComplete="one-time-code"
                    maxLength={24}
                    aria-describedby="mfa-disable-hint"
                    required
                    value={mfaOtp}
                    onChange={(e) => setMfaOtp(e.target.value)}
                    className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm tracking-[0.15em] text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                  />
                </div>
                <div className="flex justify-end gap-2 pt-1">
                  <button
                    type="button"
                    onClick={closeMfaDialog}
                    className="min-h-7 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                  >
                    Cerrar
                  </button>
                  <button
                    type="submit"
                    disabled={mfaBusy}
                    className="min-h-7 rounded bg-red-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-600 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                  >
                    {mfaBusy ? "Desactivando..." : "Desactivar MFA"}
                  </button>
                </div>
              </form>
            </div>
          )}

          {!user?.mfa_enabled && !mfaBundle && (
            <div className="space-y-3 rounded border border-slate-800 bg-slate-950/70 p-3 text-xs">
              <p className="text-slate-300">
                Haz clic para generar un secreto TOTP único offline. No se realizará ningún cambio en
                tu cuenta hasta confirmar un código válido.
              </p>
              <button
                type="button"
                disabled={mfaBusy}
                onClick={() => void handleGenerateTotpSecret()}
                className="min-h-7 rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300"
              >
                {mfaBusy ? "Generando secreto..." : "Generar secreto TOTP"}
              </button>
            </div>
          )}

          {!user?.mfa_enabled && mfaBundle && (
            <form method="post" onSubmit={(e) => void handleConfirmMfa(e)} className="space-y-3">
              <div className="space-y-2 rounded border border-slate-700 bg-slate-950 p-3 text-xs">
                <QrCodeSvg value={mfaBundle.otpauth_uri} />
                <p className="text-slate-400">Clave Base32 (TOTP SHA-1, 30s):</p>
                <p className="mt-1 break-all font-mono font-semibold text-sky-300">
                  {mfaBundle.secret_b32}
                </p>
                <p className="mt-2 text-slate-400">URI otpauth://</p>
                <p className="mt-0.5 break-all font-mono text-[11px] text-slate-300">
                  {mfaBundle.otpauth_uri}
                </p>
              </div>

              <div>
                <label htmlFor="mfa-enroll-otp" className="mb-1 block text-xs font-medium text-slate-300">
                  Confirmar con código TOTP (6 dígitos)
                </label>
                <p id="mfa-enroll-hint" className="mb-1.5 text-[11px] text-slate-400">
                  Escanea el QR o registra la clave Base32 e ingresa el código de 6 dígitos generado.
                </p>
                <input
                  id="mfa-enroll-otp"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="\d{6}"
                  maxLength={6}
                  aria-describedby="mfa-enroll-hint"
                  required
                  value={mfaOtp}
                  onChange={(e) => setMfaOtp(e.target.value)}
                  className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-base tracking-[0.25em] text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                />
              </div>

              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={closeMfaDialog}
                  className="min-h-7 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  disabled={mfaBusy}
                  className="min-h-7 rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                >
                  {mfaBusy ? "Confirmando..." : "Confirmar y activar MFA"}
                </button>
              </div>
            </form>
          )}

          {((!user?.mfa_enabled && !mfaBundle) || mfaRecoveryCodes.length > 0) && (
            <div className="flex justify-end pt-1">
              <button
                type="button"
                onClick={closeMfaDialog}
                className="min-h-7 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              >
                Cerrar
              </button>
            </div>
          )}
        </div>
      </dialog>

      <main id="main-content" tabIndex={-1} className="mx-auto flex w-full max-w-7xl flex-1 flex-col px-4 py-5">
        {children}
      </main>

      <footer className="mt-auto border-t border-slate-800 bg-[#0f172a] py-3 text-center text-xs text-slate-400">
        HostGrid Control Plane — Offline-First Linux Security Posture, CVE Distro-Aware &amp; WORM Audit
      </footer>
    </div>
  );
}
