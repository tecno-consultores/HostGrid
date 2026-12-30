// SPDX-License-Identifier: GPL-3.0-only

import { useRef, useState, type FormEvent } from "react";
import { Eye, EyeOff, KeyRound, RefreshCw, Unlock, UserPlus, Users } from "lucide-react";
import { ApiError, hostGridApi } from "../../api/client";
import { PaginationBar } from "../../components/PaginationBar";
import type { UserProfile, UserRole } from "../../types/api";
import { closeModalDialog, openModalDialog } from "../../utils/dialog";

const USERNAME_RE = /^[a-zA-Z0-9._-]{3,64}$/;
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

interface UsersRbacSectionProps {
  readonly currentUser: UserProfile | null;
  readonly isAdmin: boolean;
  readonly users: readonly UserProfile[];
  readonly usersTotal: number;
  readonly usersLimit: number;
  readonly usersOffset: number;
  readonly loading: boolean;
  readonly error: string | null;
  readonly onReload: () => Promise<void>;
  readonly onPageChange: (offset: number) => void;
  readonly onAnnounce: (msg: string) => void;
}

export function UsersRbacSection({
  currentUser,
  isAdmin,
  users,
  usersTotal,
  usersLimit,
  usersOffset,
  loading,
  error,
  onReload,
  onPageChange,
  onAnnounce,
}: UsersRbacSectionProps) {
  const [localError, setLocalError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyUserId, setBusyUserId] = useState<string | null>(null);

  const [newUsername, setNewUsername] = useState("");
  const [newUsernameTouched, setNewUsernameTouched] = useState(false);
  const [newEmail, setNewEmail] = useState("");
  const [newEmailTouched, setNewEmailTouched] = useState(false);
  const [newPassword, setNewPassword] = useState("");
  const [newPasswordTouched, setNewPasswordTouched] = useState(false);
  const [newRole, setNewRole] = useState<UserRole>("viewer");

  const resetDialogRef = useRef<HTMLDialogElement | null>(null);
  const [resetTarget, setResetTarget] = useState<UserProfile | null>(null);
  const [resetPasswordVal, setResetPasswordVal] = useState("");
  const [showResetPw, setShowResetPw] = useState(false);
  const [resetError, setResetError] = useState<string | null>(null);
  const [resetSaving, setResetSaving] = useState(false);

  const newUsernameRef = useRef<HTMLInputElement | null>(null);
  const newEmailRef = useRef<HTMLInputElement | null>(null);
  const newPasswordRef = useRef<HTMLInputElement | null>(null);

  const usernameBad = !USERNAME_RE.test(newUsername.trim());
  const emailBad = !EMAIL_RE.test(newEmail.trim());
  const passwordBad = newPassword.length < 15;
  const usernameInvalid = newUsernameTouched && usernameBad;
  const emailInvalid = newEmailTouched && emailBad;
  const passwordInvalid = newPasswordTouched && passwordBad;

  const handleCreateUser = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    setNewUsernameTouched(true);
    setNewEmailTouched(true);
    setNewPasswordTouched(true);
    setLocalError(null);
    setNotice(null);

    if (usernameBad) {
      newUsernameRef.current?.focus();
      return;
    }
    if (emailBad) {
      newEmailRef.current?.focus();
      return;
    }
    if (passwordBad) {
      newPasswordRef.current?.focus();
      return;
    }

    setBusyUserId("create");
    try {
      const created = await hostGridApi.createUser({
        username: newUsername.trim(),
        email: newEmail.trim(),
        password: newPassword,
        role: newRole,
      });
      setNewUsername("");
      setNewUsernameTouched(false);
      setNewEmail("");
      setNewEmailTouched(false);
      setNewPassword("");
      setNewPasswordTouched(false);
      setNewRole("viewer");
      onAnnounce("");
      setNotice(`Usuario "${created.username}" creado con rol ${created.role}.`);
      await onReload();
    } catch (err) {
      setLocalError(err instanceof ApiError ? err.detail : "Error creando cuenta de usuario.");
    } finally {
      setBusyUserId(null);
    }
  };

  const handleRoleChange = async (target: UserProfile, role: UserRole) => {
    setBusyUserId(target.id);
    setLocalError(null);
    setNotice(null);
    try {
      const updated = await hostGridApi.updateUser(target.id, { role });
      setNotice(`Rol de "${updated.username}" actualizado a ${updated.role}.`);
      await onReload();
    } catch (err) {
      setLocalError(err instanceof ApiError ? err.detail : "Error actualizando rol del usuario.");
    } finally {
      setBusyUserId(null);
    }
  };

  const handleToggleActive = async (target: UserProfile) => {
    setBusyUserId(target.id);
    setLocalError(null);
    setNotice(null);
    try {
      const updated = await hostGridApi.updateUser(target.id, { is_active: !target.is_active });
      setNotice(
        `Cuenta "${updated.username}" ${updated.is_active ? "activada" : "desactivada"}.`
      );
      await onReload();
    } catch (err) {
      setLocalError(
        err instanceof ApiError ? err.detail : "Error actualizando estado de la cuenta."
      );
    } finally {
      setBusyUserId(null);
    }
  };

  const handleUnlockUser = async (target: UserProfile) => {
    setBusyUserId(target.id);
    setLocalError(null);
    setNotice(null);
    try {
      const updated = await hostGridApi.updateUser(target.id, { unlock: true });
      setNotice(`Bloqueo de inicio de sesión restablecido para "${updated.username}".`);
      await onReload();
    } catch (err) {
      setLocalError(err instanceof ApiError ? err.detail : "Error desbloqueando cuenta.");
    } finally {
      setBusyUserId(null);
    }
  };

  const handleResetUserMfa = async (target: UserProfile) => {
    setBusyUserId(target.id);
    setLocalError(null);
    setNotice(null);
    try {
      const updated = await hostGridApi.resetUserMfa(target.id);
      setNotice(`MFA TOTP reiniciado para "${updated.username}" y sesiones revocadas.`);
      await onReload();
    } catch (err) {
      setLocalError(err instanceof ApiError ? err.detail : "Error reiniciando MFA del usuario.");
    } finally {
      setBusyUserId(null);
    }
  };

  const wipeResetModal = () => {
    setResetPasswordVal("");
    setShowResetPw(false);
    setResetError(null);
    setResetTarget(null);
  };

  const openResetPasswordModal = (target: UserProfile) => {
    setResetTarget(target);
    setResetPasswordVal("");
    setShowResetPw(false);
    setResetError(null);
    openModalDialog(resetDialogRef.current);
  };

  const closeResetPasswordModal = () => {
    wipeResetModal();
    closeModalDialog(resetDialogRef.current);
  };

  const handleConfirmResetPassword = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    if (!resetTarget) return;
    setResetError(null);
    if (resetPasswordVal.length < 15) {
      setResetError("La nueva contraseña debe tener al menos 15 caracteres (DISA STIG).");
      return;
    }
    setResetSaving(true);
    try {
      const updated = await hostGridApi.resetUserPassword(resetTarget.id, resetPasswordVal);
      setNotice(
        `Contraseña de "${updated.username}" restablecida y sesiones previas revocadas.`
      );
      closeResetPasswordModal();
      await onReload();
    } catch (err) {
      setResetError(err instanceof ApiError ? err.detail : "Error restableciendo contraseña.");
    } finally {
      setResetSaving(false);
    }
  };

  const combinedError = localError ?? error;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Users className="h-5 w-5 text-sky-400" aria-hidden="true" />
          <h2 id="rbac-users-heading" className="text-sm font-semibold text-slate-100">
            Gestión de Usuarios y Roles RBAC{isAdmin ? ` (${usersTotal})` : ""}
          </h2>
        </div>
        {isAdmin && (
          <button
            type="button"
            onClick={() => void onReload()}
            className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1 text-xs font-medium text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Actualizar usuarios</span>
          </button>
        )}
      </div>

      {!isAdmin ? (
        <div
          role="status"
          className="rounded border border-slate-700 bg-slate-950 p-3 text-xs text-slate-300"
        >
          La administración de usuarios, roles RBAC y desbloqueo de cuentas está restringida al
          rol <code className="font-mono text-sky-300">admin</code> (SPEC.md §1.2).
        </div>
      ) : (
        <div className="space-y-4">
          {combinedError && (
            <div role="alert" className="rounded border border-red-800 bg-red-950 p-3 text-xs text-red-200">
              {combinedError}
            </div>
          )}
          {notice && (
            <div
              role="status"
              aria-live="polite"
              className="rounded border border-emerald-700 bg-emerald-950 p-3 text-xs text-emerald-100"
            >
              {notice}
            </div>
          )}

          <form
            aria-labelledby="create-user-heading"
            onSubmit={(e) => void handleCreateUser(e)}
            noValidate
            className="space-y-3 rounded border border-slate-800 bg-slate-950/60 p-3"
          >
            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
              <UserPlus className="h-4 w-4 text-sky-400" aria-hidden="true" />
              <span id="create-user-heading">Crear cuenta de usuario</span>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <label htmlFor="new-user-username" className="mb-1 block text-xs font-medium text-slate-300">
                  Usuario
                </label>
                <input
                  ref={newUsernameRef}
                  id="new-user-username"
                  type="text"
                  required
                  minLength={3}
                  maxLength={64}
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  aria-invalid={usernameInvalid ? "true" : "false"}
                  aria-describedby={usernameInvalid ? "new-user-username-err" : undefined}
                  value={newUsername}
                  onBlur={() => {
                    setNewUsernameTouched(true);
                    if (usernameBad) {
                      onAnnounce("Error en Usuario: usa 3–64 caracteres alfanuméricos, punto, guion o guion bajo.");
                    }
                  }}
                  onChange={(e) => setNewUsername(e.target.value)}
                  placeholder="sec_approver"
                  className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500"
                />
                {usernameInvalid && (
                  <p id="new-user-username-err" className="mt-1 text-[11px] text-red-300">
                    Error: 3–64 caracteres (a-z, 0-9, ., _, -).
                  </p>
                )}
              </div>

              <div>
                <label htmlFor="new-user-email" className="mb-1 block text-xs font-medium text-slate-300">
                  Correo electrónico
                </label>
                <input
                  ref={newEmailRef}
                  id="new-user-email"
                  type="email"
                  required
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  aria-invalid={emailInvalid ? "true" : "false"}
                  aria-describedby={emailInvalid ? "new-user-email-err" : undefined}
                  value={newEmail}
                  onBlur={() => {
                    setNewEmailTouched(true);
                    if (emailBad) {
                      onAnnounce("Error en Correo electrónico: ingresa un formato válido.");
                    }
                  }}
                  onChange={(e) => setNewEmail(e.target.value)}
                  placeholder="approver@corp.internal"
                  className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 placeholder-slate-500"
                />
                {emailInvalid && (
                  <p id="new-user-email-err" className="mt-1 text-[11px] text-red-300">
                    Error: ingresa un correo electrónico válido.
                  </p>
                )}
              </div>

              <div>
                <label htmlFor="new-user-password" className="mb-1 block text-xs font-medium text-slate-300">
                  Contraseña inicial (mín. 15)
                </label>
                <input
                  ref={newPasswordRef}
                  id="new-user-password"
                  type="password"
                  required
                  minLength={15}
                  autoComplete="new-password"
                  aria-invalid={passwordInvalid ? "true" : "false"}
                  aria-describedby={passwordInvalid ? "new-user-password-err" : undefined}
                  value={newPassword}
                  onBlur={() => {
                    setNewPasswordTouched(true);
                    if (passwordBad) {
                      onAnnounce("Error en Contraseña: se requieren al menos 15 caracteres.");
                    }
                  }}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
                />
                {passwordInvalid && (
                  <p id="new-user-password-err" className="mt-1 text-[11px] text-red-300">
                    Error: mínimo 15 caracteres obligatorios (DISA STIG).
                  </p>
                )}
              </div>

              <div>
                <label htmlFor="new-user-role" className="mb-1 block text-xs font-medium text-slate-300">
                  Rol RBAC
                </label>
                <select
                  id="new-user-role"
                  value={newRole}
                  onChange={(e) => setNewRole(e.target.value as UserRole)}
                  className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
                >
                  <option value="viewer">viewer (solo lectura)</option>
                  <option value="operator">operator (Maker / ingesta)</option>
                  <option value="approver">approver (Checker)</option>
                  <option value="admin">admin (administración total)</option>
                </select>
              </div>
            </div>

            <button
              type="submit"
              disabled={busyUserId === "create"}
              className="min-h-7 rounded-md bg-sky-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
            >
              {busyUserId === "create" ? "Creando cuenta..." : "Crear Usuario"}
            </button>
          </form>

          {loading && users.length === 0 ? (
            <p className="text-xs text-slate-400">Cargando directorio de usuarios...</p>
          ) : (
            <>
              <div
                tabIndex={0}
                role="region"
                aria-labelledby="rbac-users-caption"
                className="hg-table-wrapper hg-scroller rounded border border-slate-800"
              >
                <table className="hg-data-table text-left text-xs">
                  <caption id="rbac-users-caption" className="sr-only">
                    Usuarios registrados en HostGrid y controles de rol, activación y desbloqueo
                  </caption>
                  <thead>
                    <tr className="border-b border-slate-700 text-[11px] uppercase text-slate-300">
                      <th scope="col" className="px-3 py-2">Usuario</th>
                      <th scope="col" className="px-3 py-2">Correo</th>
                      <th scope="col" className="px-3 py-2">Rol RBAC</th>
                      <th scope="col" className="px-3 py-2">Estado</th>
                      <th scope="col" className="px-3 py-2">Acciones</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {users.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-3 py-4 text-center text-slate-400">
                          No hay cuentas registradas.
                        </td>
                      </tr>
                    ) : (
                      users.map((u) => {
                        const isSelf = u.id === currentUser?.id;
                        const isBusy = busyUserId === u.id;
                        return (
                          <tr key={u.id} className="hover:bg-slate-900/70">
                            <th scope="row" className="px-3 py-2 font-mono text-slate-100">
                              {u.username}
                              {isSelf && (
                                <span className="ml-1.5 rounded border border-sky-800 bg-sky-950 px-1 py-0.5 text-[10px] font-normal text-sky-200">
                                  Tu cuenta
                                </span>
                              )}
                            </th>
                            <td data-label="Correo" className="px-3 py-2 text-slate-300">{u.email}</td>
                            <td data-label="Rol RBAC" className="px-3 py-2">
                              <select
                                aria-label={`Rol de ${u.username}`}
                                value={u.role}
                                disabled={isSelf || isBusy}
                                onChange={(e) => void handleRoleChange(u, e.target.value as UserRole)}
                                className="rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-100 disabled:opacity-50"
                              >
                                <option value="viewer">viewer</option>
                                <option value="operator">operator</option>
                                <option value="approver">approver</option>
                                <option value="admin">admin</option>
                              </select>
                            </td>
                            <td data-label="Estado" className="px-3 py-2">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span
                                  className={`inline-flex rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                                    u.is_active
                                      ? "border-emerald-700 bg-emerald-950 text-emerald-200"
                                      : "border-red-700 bg-red-950 text-red-200"
                                  }`}
                                >
                                  {u.is_active ? "ACTIVO" : "INACTIVO"}
                                </span>
                                {u.mfa_enabled && (
                                  <span className="inline-flex rounded border border-sky-700 bg-sky-950 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sky-200">
                                    MFA ON
                                  </span>
                                )}
                              </div>
                            </td>
                            <td data-label="Acciones" className="px-3 py-2">
                              <div className="flex flex-wrap items-center gap-2">
                                <button
                                  type="button"
                                  aria-label={`${u.is_active ? "Desactivar" : "Activar"} cuenta de ${u.username}`}
                                  disabled={isSelf || isBusy}
                                  onClick={() => void handleToggleActive(u)}
                                  className="min-h-6 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-40"
                                >
                                  {u.is_active ? "Desactivar" : "Activar"}
                                </button>
                                <button
                                  type="button"
                                  aria-label={`Desbloquear cuenta de ${u.username}`}
                                  disabled={isBusy}
                                  onClick={() => void handleUnlockUser(u)}
                                  className="inline-flex min-h-6 items-center gap-1 rounded border border-amber-700 bg-amber-950 px-2.5 py-1 text-[11px] font-medium text-amber-200 hover:bg-amber-900 disabled:opacity-40"
                                >
                                  <Unlock className="h-3 w-3" aria-hidden="true" />
                                  <span>Desbloquear</span>
                                </button>
                                <button
                                  type="button"
                                  aria-label={`Restablecer clave de ${u.username}`}
                                  disabled={isBusy}
                                  onClick={() => openResetPasswordModal(u)}
                                  className="inline-flex min-h-6 items-center gap-1 rounded border border-sky-700 bg-sky-950 px-2.5 py-1 text-[11px] font-medium text-sky-200 hover:bg-sky-900 disabled:opacity-40"
                                >
                                  <KeyRound className="h-3 w-3" aria-hidden="true" />
                                  <span>Restablecer clave</span>
                                </button>
                                {u.mfa_enabled && (
                                  <button
                                    type="button"
                                    aria-label={`Reiniciar MFA de ${u.username}`}
                                    disabled={isBusy}
                                    onClick={() => void handleResetUserMfa(u)}
                                    className="min-h-6 rounded border border-purple-700 bg-purple-950 px-2.5 py-1 text-[11px] font-medium text-purple-200 hover:bg-purple-900 disabled:opacity-40"
                                  >
                                    Reiniciar MFA
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
              <PaginationBar
                label="usuarios RBAC"
                total={usersTotal}
                limit={usersLimit}
                offset={usersOffset}
                disabled={loading}
                onPageChange={onPageChange}
              />
            </>
          )}
        </div>
      )}

      <dialog
        ref={resetDialogRef}
        onClose={wipeResetModal}
        aria-labelledby="admin-reset-pw-title"
        className="w-full max-w-md rounded-lg border border-slate-700 bg-[#0f172a] p-5 text-slate-100 shadow-xl"
      >
        <h2 id="admin-reset-pw-title" className="text-base font-semibold text-slate-50">
          Restablecer contraseña de {resetTarget?.username ?? "usuario"}
        </h2>
        <p className="mt-1 text-xs text-slate-400">
          Desbloquea la cuenta e invalida cualquier sesión JWT activa de este usuario.
        </p>

        <form
          method="post"
          onSubmit={(e) => void handleConfirmResetPassword(e)}
          className="mt-4 space-y-3"
        >
          {resetError && (
            <div role="alert" className="rounded border border-red-800 bg-red-950 p-2.5 text-xs text-red-200">
              {resetError}
            </div>
          )}

          <div>
            <div className="mb-1 flex items-center justify-between">
              <label htmlFor="admin-reset-pw-input" className="block text-xs font-medium text-slate-300">
                Nueva contraseña (mín. 15 caracteres)
              </label>
              <button
                type="button"
                aria-pressed={showResetPw}
                onClick={() => setShowResetPw((prev) => !prev)}
                className="inline-flex min-h-6 items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-sky-300 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              >
                {showResetPw ? (
                  <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>{showResetPw ? "Ocultar" : "Mostrar"}</span>
              </button>
            </div>
            <input
              id="admin-reset-pw-input"
              name="new_password"
              type={showResetPw ? "text" : "password"}
              autoComplete="new-password"
              minLength={15}
              required
              autoFocus
              data-autofocus=""
              value={resetPasswordVal}
              onChange={(e) => setResetPasswordVal(e.target.value)}
              className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={closeResetPasswordModal}
              className="min-h-7 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            >
              Cancelar
            </button>
            <button
              type="submit"
              disabled={resetSaving}
              className="min-h-7 rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            >
              {resetSaving ? "Restableciendo..." : "Confirmar restablecimiento"}
            </button>
          </div>
        </form>
      </dialog>
    </div>
  );
}
