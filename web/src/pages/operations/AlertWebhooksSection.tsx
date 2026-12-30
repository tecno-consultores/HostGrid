// SPDX-License-Identifier: GPL-3.0-only

import { useEffect, useRef, useState, type FormEvent } from "react";
import { Bell, Pencil, RefreshCw, Send, Trash2 } from "lucide-react";
import { ApiError, hostGridApi } from "../../api/client";
import { PaginationBar } from "../../components/PaginationBar";
import type {
  AlertEventType,
  AlertWebhookItem,
  MaintenancePruneResponse,
} from "../../types/api";
import { closeModalDialog, openModalDialog } from "../../utils/dialog";

const SUBSCRIBABLE_EVENTS: readonly AlertEventType[] = [
  "cve.critical_exposed",
  "hardening.score_drop",
  "patch_plan.pending_approval",
  "patch_plan.rolled_back",
];

interface AlertWebhooksSectionProps {
  readonly isAdmin: boolean;
  readonly webhooks: readonly AlertWebhookItem[];
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
  readonly loading?: boolean;
  readonly loadError?: string | null;
  readonly onPageChange: (offset: number) => void;
  readonly onReload: () => Promise<void>;
  readonly onTelemetryRefresh: () => void;
}

export function AlertWebhooksSection({
  isAdmin,
  webhooks,
  total,
  limit,
  offset,
  loading = false,
  loadError = null,
  onPageChange,
  onReload,
  onTelemetryRefresh,
}: AlertWebhooksSectionProps) {
  const [hookName, setHookName] = useState("");
  const [hookUrl, setHookUrl] = useState("");
  const [hookSecret, setHookSecret] = useState("");
  const [hookEvents, setHookEvents] = useState<readonly AlertEventType[]>([
    "cve.critical_exposed",
  ]);
  const [hookBusy, setHookBusy] = useState(false);
  const [hookError, setHookError] = useState<string | null>(null);
  const [hookNotice, setHookNotice] = useState<string | null>(null);

  const [pruneBusy, setPruneBusy] = useState(false);
  const [pruneNotice, setPruneNotice] = useState<MaintenancePruneResponse | null>(null);
  const [pruneError, setPruneError] = useState<string | null>(null);

  const editDialogRef = useRef<HTMLDialogElement | null>(null);
  const [editTarget, setEditTarget] = useState<AlertWebhookItem | null>(null);
  const [editName, setEditName] = useState("");
  const [editUrl, setEditUrl] = useState("");
  const [editActive, setEditActive] = useState(true);
  const [editEvents, setEditEvents] = useState<readonly AlertEventType[]>([]);
  const [editError, setEditError] = useState<string | null>(null);

  const deleteDialogRef = useRef<HTMLDialogElement | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<AlertWebhookItem | null>(null);

  useEffect(() => {
    if (editTarget) {
      openModalDialog(editDialogRef.current);
    }
  }, [editTarget]);

  useEffect(() => {
    if (deleteTarget) {
      openModalDialog(deleteDialogRef.current);
    }
  }, [deleteTarget]);

  const toggleEvent = (
    list: readonly AlertEventType[],
    ev: AlertEventType,
    setter: (next: readonly AlertEventType[]) => void
  ) => {
    setter(list.includes(ev) ? list.filter((x) => x !== ev) : [...list, ev]);
  };

  const handleCreateWebhook = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    setHookError(null);
    setHookNotice(null);
    if (
      hookName.trim().length < 3 ||
      hookSecret.length < 16 ||
      !hookUrl.trim().startsWith("https://") ||
      hookEvents.length === 0
    ) {
      setHookError(
        "Indica un nombre (>= 3 caracteres), URL https://, secreto HMAC (>= 16 caracteres) y al menos un evento."
      );
      return;
    }
    setHookBusy(true);
    try {
      const created = await hostGridApi.createAlertWebhook({
        name: hookName.trim(),
        target_url: hookUrl.trim(),
        secret: hookSecret,
        events: hookEvents,
        is_active: true,
      });
      setHookName("");
      setHookUrl("");
      setHookSecret("");
      setHookEvents(["cve.critical_exposed"]);
      setHookNotice(`Webhook "${created.name}" registrado y cifrado con Vault (${created.vault_kid}).`);
      await onReload();
    } catch (err) {
      setHookError(err instanceof ApiError ? err.detail : "Error registrando webhook de alerta.");
    } finally {
      setHookBusy(false);
    }
  };

  const openEditWebhook = (wh: AlertWebhookItem) => {
    setEditTarget(wh);
    setEditName(wh.name);
    setEditUrl(wh.target_url);
    setEditActive(wh.is_active);
    setEditEvents(
      wh.events.filter((e): e is AlertEventType =>
        (SUBSCRIBABLE_EVENTS as readonly string[]).includes(e)
      )
    );
    setEditError(null);
  };

  const handleSaveEdit = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    if (!editTarget) return;
    setEditError(null);
    setHookError(null);
    setHookNotice(null);
    if (
      editName.trim().length < 3 ||
      !editUrl.trim().startsWith("https://") ||
      editEvents.length === 0
    ) {
      setEditError(
        "Indica un nombre (>= 3 caracteres), URL https:// y al menos un evento suscrito."
      );
      return;
    }
    setHookBusy(true);
    try {
      const updated = await hostGridApi.updateAlertWebhook(editTarget.id, {
        name: editName.trim(),
        target_url: editUrl.trim(),
        events: editEvents,
        is_active: editActive,
      });
      setHookNotice(`Webhook "${updated.name}" actualizado.`);
      closeModalDialog(editDialogRef.current);
      setEditTarget(null);
      await onReload();
    } catch (err) {
      setEditError(err instanceof ApiError ? err.detail : "Error actualizando webhook.");
    } finally {
      setHookBusy(false);
    }
  };

  const handleTestWebhook = async (hook: AlertWebhookItem) => {
    setHookBusy(true);
    setHookError(null);
    setHookNotice(null);
    try {
      const delivery = await hostGridApi.testAlertWebhook(hook.id);
      setHookNotice(
        `Prueba enviada a "${hook.name}": estado ${delivery.status}${delivery.http_status ? ` (HTTP ${delivery.http_status})` : ""}.`
      );
      onTelemetryRefresh();
    } catch (err) {
      setHookError(err instanceof ApiError ? err.detail : "Error enviando prueba de webhook.");
    } finally {
      setHookBusy(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setHookBusy(true);
    setHookError(null);
    setHookNotice(null);
    try {
      await hostGridApi.deleteAlertWebhook(deleteTarget.id);
      setHookNotice(`Webhook "${deleteTarget.name}" eliminado.`);
      closeModalDialog(deleteDialogRef.current);
      setDeleteTarget(null);
      if (webhooks.length === 1 && offset > 0) {
        onPageChange(Math.max(0, offset - limit));
      } else {
        await onReload();
      }
    } catch (err) {
      setHookError(err instanceof ApiError ? err.detail : "Error eliminando webhook.");
      closeModalDialog(deleteDialogRef.current);
      setDeleteTarget(null);
    } finally {
      setHookBusy(false);
    }
  };

  const handlePruneAuthMaintenance = async (dryRun = false) => {
    setPruneBusy(true);
    setPruneError(null);
    setPruneNotice(null);
    try {
      const res = await hostGridApi.pruneExpiredAuthArtifacts(dryRun);
      setPruneNotice(res);
    } catch (err) {
      setPruneError(
        err instanceof ApiError ? err.detail : "Error ejecutando purga de mantenimiento."
      );
    } finally {
      setPruneBusy(false);
    }
  };

  return (
    <div className="space-y-3 rounded border border-slate-800 bg-slate-950/70 p-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Bell className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <h3 className="font-semibold text-slate-100">
            Webhooks de Alertas Firmados (HMAC-SHA256){isAdmin ? " y Mantenimiento" : " (Solo Lectura)"}
          </h3>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loading || hookBusy}
            onClick={() => void onReload()}
            className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Actualizar webhooks</span>
          </button>
          {isAdmin && (
            <>
              <button
                type="button"
                disabled={pruneBusy}
                onClick={() => void handlePruneAuthMaintenance(true)}
                className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded border border-sky-800 bg-sky-950 px-2.5 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-900 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              >
                <span>Simular retención</span>
              </button>
              <button
                type="button"
                disabled={pruneBusy}
                onClick={() => void handlePruneAuthMaintenance(false)}
                className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{pruneBusy ? "Purgando..." : "Purgar tokens y desafíos expirados"}</span>
              </button>
            </>
          )}
        </div>
      </div>

      {pruneError && (
        <div role="alert" className="rounded border border-red-800 bg-red-950 p-2 text-red-200">
          {pruneError}
        </div>
      )}
      {pruneNotice && (
        <div
          role="status"
          className="rounded border border-emerald-800 bg-emerald-950 p-2 text-emerald-200 tabular-nums"
        >
          {pruneNotice.dry_run ? "Simulación de retención: " : "Mantenimiento completado: "}
          {pruneNotice.pruned_revoked_tokens} tokens JWT y {pruneNotice.pruned_mfa_challenges}{" "}
          desafíos MFA expirados
          {(pruneNotice.pruned_snapshots ?? 0) > 0 ||
          (pruneNotice.pruned_alert_deliveries ?? 0) > 0 ||
          (pruneNotice.pruned_idempotency_records ?? 0) > 0
            ? `, ${pruneNotice.pruned_snapshots ?? 0} snapshots, ${pruneNotice.pruned_alert_deliveries ?? 0} entregas y ${pruneNotice.pruned_idempotency_records ?? 0} registros de idempotencia`
            : ""}
          {pruneNotice.dry_run ? " elegibles para purga." : " purgados."}
        </div>
      )}

      {isAdmin && (
        <form onSubmit={(e) => void handleCreateWebhook(e)} className="space-y-2.5">
          <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
            <div>
              <label htmlFor="webhook-name" className="mb-1 block text-[11px] text-slate-300">
                Nombre del webhook
              </label>
              <input
                id="webhook-name"
                type="text"
                value={hookName}
                onChange={(e) => setHookName(e.target.value)}
                placeholder="SIEM SOC"
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              />
            </div>
            <div>
              <label htmlFor="webhook-url" className="mb-1 block text-[11px] text-slate-300">
                URL destino (https://)
              </label>
              <input
                id="webhook-url"
                type="url"
                value={hookUrl}
                onChange={(e) => setHookUrl(e.target.value)}
                placeholder="https://siem.example.com/hostgrid"
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              />
            </div>
            <div>
              <label htmlFor="webhook-secret" className="mb-1 block text-[11px] text-slate-300">
                Secreto HMAC (mín. 16 caracteres)
              </label>
              <input
                id="webhook-secret"
                type="password"
                autoComplete="new-password"
                value={hookSecret}
                onChange={(e) => setHookSecret(e.target.value)}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <fieldset className="flex min-w-0 max-w-full flex-wrap items-center gap-3">
              <legend className="sr-only">Eventos suscritos</legend>
              {SUBSCRIBABLE_EVENTS.map((ev) => (
                <label key={ev} className="inline-flex cursor-pointer items-center gap-1.5 font-mono text-[11px] text-slate-300">
                  <input
                    type="checkbox"
                    checked={hookEvents.includes(ev)}
                    onChange={() => toggleEvent(hookEvents, ev, setHookEvents)}
                  />
                  <span>{ev}</span>
                </label>
              ))}
            </fieldset>
            <button
              type="submit"
              disabled={hookBusy}
              className="min-h-7 rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
            >
              Registrar Webhook
            </button>
          </div>
        </form>
      )}

      {loadError && (
        <div role="alert" className="rounded border border-red-800 bg-red-950 p-2 text-red-200">
          {loadError}
        </div>
      )}
      {hookError && (
        <div role="alert" className="rounded border border-red-800 bg-red-950 p-2 text-red-200">
          {hookError}
        </div>
      )}
      {hookNotice && (
        <div role="status" className="rounded border border-emerald-800 bg-emerald-950 p-2 text-emerald-200">
          {hookNotice}
        </div>
      )}

      {webhooks.length === 0 ? (
        <p className="text-[11px] text-slate-400">No hay webhooks de alerta configurados.</p>
      ) : (
        <>
          <ul role="list" className="divide-y divide-slate-800 rounded border border-slate-800">
            {webhooks.map((wh) => (
              <li key={wh.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                <div className="min-w-0 max-w-full break-words">
                  <span className="font-semibold text-slate-100">{wh.name}</span>{" "}
                  <span className="break-all font-mono text-[11px] text-slate-400">{wh.target_url}</span>
                  <span className="ml-2 inline-block break-all rounded border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-sky-200">
                    {wh.events.join(", ")}
                  </span>
                  {!wh.is_active && (
                    <span className="ml-1.5 rounded border border-amber-700 bg-amber-950 px-1.5 py-0.5 font-mono text-[10px] text-amber-200">
                      PAUSADO
                    </span>
                  )}
                </div>
                {isAdmin && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      aria-label={`Editar webhook ${wh.name}`}
                      disabled={hookBusy}
                      onClick={() => openEditWebhook(wh)}
                      className="inline-flex min-h-6 pointer-coarse:min-h-[44px] items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-800 disabled:opacity-50"
                    >
                      <Pencil className="h-3 w-3" aria-hidden="true" />
                      <span>Editar</span>
                    </button>
                    <button
                      type="button"
                      aria-label={`Probar webhook ${wh.name}`}
                      disabled={hookBusy}
                      onClick={() => void handleTestWebhook(wh)}
                      className="inline-flex min-h-6 pointer-coarse:min-h-[44px] items-center gap-1 rounded border border-sky-700 bg-sky-950 px-2.5 py-1 text-[11px] font-medium text-sky-200 hover:bg-sky-900 disabled:opacity-50"
                    >
                      <Send className="h-3 w-3" aria-hidden="true" />
                      <span>Probar</span>
                    </button>
                    <button
                      type="button"
                      aria-label={`Eliminar webhook ${wh.name}`}
                      disabled={hookBusy}
                      onClick={() => setDeleteTarget(wh)}
                      className="inline-flex min-h-6 pointer-coarse:min-h-[44px] items-center gap-1 rounded border border-red-700 bg-red-950 px-2.5 py-1 text-[11px] font-medium text-red-200 hover:bg-red-900 disabled:opacity-50"
                    >
                      <Trash2 className="h-3 w-3" aria-hidden="true" />
                      <span>Eliminar</span>
                    </button>
                  </div>
                )}
              </li>
            ))}
          </ul>
          <PaginationBar
            label="webhooks de alertas"
            total={total}
            limit={limit}
            offset={offset}
            disabled={hookBusy}
            onPageChange={onPageChange}
          />
        </>
      )}

      <dialog
        ref={editDialogRef}
        onClose={() => {
          setEditTarget(null);
          setEditError(null);
        }}
        aria-labelledby={editTarget ? "edit-webhook-title" : undefined}
        className="w-full max-w-md rounded-lg border border-slate-700 bg-[#0f172a] p-5 text-slate-100 shadow-xl"
      >
        {editTarget && (
          <>
            <h2 id="edit-webhook-title" className="text-base font-semibold text-slate-50">
              Editar webhook {editTarget.name}
            </h2>
            <form method="post" noValidate onSubmit={(e) => void handleSaveEdit(e)} className="mt-4 space-y-3">
              {editError && (
                <div role="alert" className="rounded border border-red-800 bg-red-950 p-2 text-xs text-red-200">
                  {editError}
                </div>
              )}
              <div>
                <label htmlFor="edit-wh-name" className="mb-1 block text-xs text-slate-300">
                  Editar nombre del webhook
                </label>
                <input
                  id="edit-wh-name"
                  type="text"
                  required
                  minLength={3}
                  data-autofocus=""
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="edit-wh-url" className="mb-1 block text-xs text-slate-300">
                  URL destino (https://)
                </label>
                <input
                  id="edit-wh-url"
                  type="url"
                  required
                  value={editUrl}
                  onChange={(e) => setEditUrl(e.target.value)}
                  className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
                />
              </div>
              <label className="inline-flex items-center gap-2 text-xs text-slate-200">
                <input
                  type="checkbox"
                  checked={editActive}
                  onChange={(e) => setEditActive(e.target.checked)}
                />
                <span>Suscripción activa</span>
              </label>
              <fieldset className="flex flex-wrap gap-2">
                <legend className="sr-only">Eventos suscritos del webhook</legend>
                {SUBSCRIBABLE_EVENTS.map((ev) => (
                  <label key={ev} className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-300">
                    <input
                      type="checkbox"
                      checked={editEvents.includes(ev)}
                      onChange={() => toggleEvent(editEvents, ev, setEditEvents)}
                    />
                    <span>{ev}</span>
                  </label>
                ))}
              </fieldset>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => {
                    closeModalDialog(editDialogRef.current);
                    setEditTarget(null);
                    setEditError(null);
                  }}
                  className="min-h-7 pointer-coarse:min-h-[44px] rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  disabled={hookBusy}
                  className="min-h-7 pointer-coarse:min-h-[44px] rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                >
                  Guardar webhook
                </button>
              </div>
            </form>
          </>
        )}
      </dialog>

      <dialog
        ref={deleteDialogRef}
        onClose={() => setDeleteTarget(null)}
        aria-labelledby={deleteTarget ? "delete-webhook-title" : undefined}
        className="w-full max-w-md rounded-lg border border-red-800 bg-[#0f172a] p-5 text-slate-100 shadow-xl"
      >
        {deleteTarget && (
          <>
            <h2 id="delete-webhook-title" className="text-base font-semibold text-slate-50">
              Eliminar webhook {deleteTarget.name}
            </h2>
            <p className="mt-2 text-xs text-slate-300">
              Se detendrán inmediatamente las entregas firmadas HMAC-SHA256 a este destino.
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                autoFocus
                data-autofocus=""
                onClick={() => {
                  closeModalDialog(deleteDialogRef.current);
                  setDeleteTarget(null);
                }}
                className="min-h-7 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200"
              >
                Cancelar
              </button>
              <button
                type="button"
                disabled={hookBusy}
                onClick={() => void handleConfirmDelete()}
                className="min-h-7 rounded bg-red-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-600 disabled:opacity-50"
              >
                Confirmar eliminación
              </button>
            </div>
          </>
        )}
      </dialog>
    </div>
  );
}
