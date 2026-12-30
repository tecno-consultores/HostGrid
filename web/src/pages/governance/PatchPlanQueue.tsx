// SPDX-License-Identifier: GPL-3.0-only

import { useState } from "react";
import { Ban, CheckCircle2, Eye, Play, RotateCcw, ShieldAlert, XCircle } from "lucide-react";
import { PaginationBar } from "../../components/PaginationBar";
import type {
  PatchPlanItem,
  PatchPlanStatus,
  UserProfile,
  WaveHealthReportInput,
} from "../../types/api";

const STATUS_STYLE: Readonly<Record<PatchPlanStatus, { cls: string; marker: string }>> = {
  DRAFT: { cls: "border-slate-700 bg-slate-900 text-slate-200", marker: "○" },
  REPO_PRECHECK: { cls: "border-sky-800 bg-sky-950 text-sky-200", marker: "●" },
  FAILED_PRECHECK: { cls: "border-red-700 bg-red-950 text-red-200", marker: "✕" },
  DRY_RUN_READY: { cls: "border-amber-700 bg-amber-950 text-amber-200", marker: "▲" },
  FAILED_DRY_RUN: { cls: "border-red-700 bg-red-950 text-red-200", marker: "✕" },
  PENDING_APPROVAL: { cls: "border-indigo-700 bg-indigo-950 text-indigo-200", marker: "◆" },
  APPROVED: { cls: "border-emerald-700 bg-emerald-950 text-emerald-200", marker: "✓" },
  REJECTED: { cls: "border-red-700 bg-red-950 text-red-200", marker: "✕" },
  CANCELLED: { cls: "border-slate-600 bg-slate-900 text-slate-300", marker: "⊘" },
  CANARY_WAVE: { cls: "border-sky-700 bg-sky-950 text-sky-200", marker: "▶" },
  ROLLOUT_IN_PROGRESS: { cls: "border-sky-700 bg-sky-950 text-sky-200", marker: "▶" },
  COMPLETED: { cls: "border-emerald-700 bg-emerald-950 text-emerald-200", marker: "✓" },
  ROLLED_BACK: { cls: "border-orange-700 bg-orange-950 text-orange-200", marker: "↺" },
};

const ALL_PATCH_PLAN_STATUSES: readonly PatchPlanStatus[] = [
  "DRAFT",
  "REPO_PRECHECK",
  "FAILED_PRECHECK",
  "DRY_RUN_READY",
  "FAILED_DRY_RUN",
  "PENDING_APPROVAL",
  "APPROVED",
  "REJECTED",
  "CANCELLED",
  "CANARY_WAVE",
  "ROLLOUT_IN_PROGRESS",
  "COMPLETED",
  "ROLLED_BACK",
];

const CANCELLABLE_STATUSES = new Set<PatchPlanStatus>([
  "DRY_RUN_READY",
  "PENDING_APPROVAL",
  "APPROVED",
]);

function PlanStatusBadge({ status }: { readonly status: PatchPlanStatus }) {
  const style = STATUS_STYLE[status] ?? STATUS_STYLE.DRAFT;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${style.cls}`}
    >
      <span aria-hidden="true">{style.marker}</span>
      <span>{status}</span>
    </span>
  );
}

interface WaveCounts {
  readonly healthy: string;
  readonly failed: string;
  readonly unreachable: string;
}

interface PatchPlanQueueProps {
  readonly user: UserProfile | null;
  readonly plans: readonly PatchPlanItem[];
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
  readonly statusFilter: string;
  readonly loading: boolean;
  readonly busyPlanId: string | null;
  readonly canOperate: boolean;
  readonly canApprove: boolean;
  readonly hostNameById: ReadonlyMap<string, string>;
  readonly onChangeStatusFilter: (value: string) => void;
  readonly onPageChange: (offset: number) => void;
  readonly onInspectPlan: (planId: string) => void;
  readonly onSubmitDryRun: (plan: PatchPlanItem) => void;
  readonly onDecision: (
    plan: PatchPlanItem,
    decision: "approved" | "rejected",
    rationale: string,
    stepUpCode: string
  ) => Promise<boolean>;
  readonly onCancelPlan: (plan: PatchPlanItem, rationale: string) => Promise<boolean>;
  readonly onStartCanary: (planId: string, stepUpCode: string) => Promise<boolean>;
  readonly onReportWave: (plan: PatchPlanItem, payload: WaveHealthReportInput) => void;
}

export function PatchPlanQueue({
  user,
  plans,
  total,
  limit,
  offset,
  statusFilter,
  loading,
  busyPlanId,
  canOperate,
  canApprove,
  hostNameById,
  onChangeStatusFilter,
  onPageChange,
  onInspectPlan,
  onSubmitDryRun,
  onDecision,
  onCancelPlan,
  onStartCanary,
  onReportWave,
}: PatchPlanQueueProps) {
  const [rationales, setRationales] = useState<Record<string, string>>({});
  const [cancelRationales, setCancelRationales] = useState<Record<string, string>>({});
  const [cancelErrors, setCancelErrors] = useState<Record<string, string | null>>({});
  const [stepUpCodes, setStepUpCodes] = useState<Record<string, string>>({});
  const [waveCounts, setWaveCounts] = useState<Record<string, WaveCounts>>({});

  const waveKeyFor = (plan: PatchPlanItem): string =>
    `${plan.id}:${plan.active_wave_number ?? 1}`;

  const getWaveCounts = (plan: PatchPlanItem): WaveCounts => {
    const existing = waveCounts[waveKeyFor(plan)];
    if (existing) return existing;
    const waveNum = plan.active_wave_number ?? 1;
    const wave = plan.waves.find((w) => w.wave_number === waveNum);
    return {
      healthy: String(wave?.host_ids.length ?? 1),
      failed: "0",
      unreachable: "0",
    };
  };

  const triggerQuickWave = (plan: PatchPlanItem, simulateFailure: boolean) => {
    const waveNum = plan.active_wave_number ?? 1;
    const wave = plan.waves.find((w) => w.wave_number === waveNum);
    const waveCount = wave?.host_ids.length ?? 1;
    const threshold = plan.policy.max_failed_hosts ?? 0;
    const neededFailures = Math.max(1, threshold + 1);
    let failedHosts = simulateFailure ? Math.min(waveCount, neededFailures) : 0;
    let unreachableHosts = 0;
    let healthyHosts = simulateFailure ? Math.max(0, waveCount - failedHosts) : waveCount;
    if (simulateFailure && failedHosts <= threshold) {
      unreachableHosts = 1;
      failedHosts = Math.max(0, waveCount - 1);
      healthyHosts = 0;
    }
    onReportWave(plan, {
      wave_number: waveNum,
      healthy_hosts: healthyHosts,
      failed_hosts: failedHosts,
      unreachable_hosts: unreachableHosts,
    });
  };

  return (
    <section aria-labelledby="plans-queue-heading" className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="plans-queue-heading" className="text-sm font-semibold text-slate-100">
          Cola de Planes de Parcheo ({total})
        </h2>
        <select
          aria-label="Filtrar planes por estado"
          value={statusFilter}
          onChange={(e) => onChangeStatusFilter(e.target.value)}
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        >
          <option value="">Todos los estados</option>
          {ALL_PATCH_PLAN_STATUSES.map((st) => (
            <option key={st} value={st}>
              {st}
            </option>
          ))}
        </select>
      </div>

      {loading ? (
        <p className="text-xs text-slate-400">Cargando planes de gobernanza...</p>
      ) : plans.length === 0 ? (
        <p className="rounded-md border border-slate-800 bg-[#0f172a] p-4 text-xs text-slate-400">
          No existen planes de parcheo todavía.
        </p>
      ) : (
        <>
          <ul role="list" className="space-y-3">
            {plans.map((plan) => {
              const isCreator = user?.id === plan.created_by;
              const canCancel = canOperate && CANCELLABLE_STATUSES.has(plan.status);
              const waveKey = waveKeyFor(plan);
              const counts = getWaveCounts(plan);

              return (
                <li
                  key={plan.id}
                  className="space-y-3 rounded-md border border-slate-800 bg-[#0f172a] p-4 text-xs"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <PlanStatusBadge status={plan.status} />
                        <span className="text-sm font-semibold text-slate-100">{plan.title}</span>
                      </div>
                      <p className="font-mono text-[11px] text-slate-400">
                        Maker: {plan.created_by_username} · Paquetes:{" "}
                        <span className="text-sky-300">{plan.packages.join(", ")}</span> · Hosts:{" "}
                        {plan.target_host_ids.length} · Canario: {plan.canary_percent}% · Safe Mode:{" "}
                        {plan.policy.safe_mode_enabled === false
                          ? "OFF"
                          : `ON (máx. fallos: ${plan.policy.max_failed_hosts ?? 0}, inalcanzable: ${plan.policy.rollback_on_unreachable === false ? "no" : "rollback"})`}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        aria-label={`Ver detalle de ${plan.title}`}
                        onClick={() => onInspectPlan(plan.id)}
                        className="inline-flex min-h-6 items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                      >
                        <Eye className="h-3 w-3" aria-hidden="true" />
                        <span>Detalle</span>
                      </button>
                      <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                        {plan.created_at.slice(0, 19).replace("T", " ")}Z
                      </span>
                    </div>
                  </div>

                  {plan.waves.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {plan.waves.map((w) => (
                        <span
                          key={w.wave_number}
                          className={`rounded border px-2 py-0.5 font-mono text-[11px] tabular-nums ${
                            plan.active_wave_number === w.wave_number
                              ? "border-sky-500 bg-sky-950 text-sky-200"
                              : "border-slate-700 bg-slate-950 text-slate-300"
                          }`}
                        >
                          {w.is_canary ? `Ola ${w.wave_number} (Canario)` : `Ola ${w.wave_number}`}:{" "}
                          {w.host_ids.length} host(s)
                        </span>
                      ))}
                    </div>
                  )}

                  {plan.status === "FAILED_PRECHECK" &&
                    (plan.precheck.blocked_host_ids?.length ?? 0) > 0 && (
                      <div
                        role="status"
                        className="rounded border border-red-800 bg-red-950/60 px-2.5 py-1.5 text-[11px] text-red-200"
                      >
                        Bloqueado en Precheck (sin repositorio firmado/accesible):{" "}
                        <span className="font-mono">
                          {plan.precheck.blocked_host_ids
                            ?.map((id) => hostNameById.get(id) ?? id)
                            .join(", ")}
                        </span>
                      </div>
                    )}

                  {plan.status === "DRY_RUN_READY" && canOperate && (
                    <div className="flex flex-wrap items-center gap-2 border-t border-slate-800 pt-3">
                      <button
                        type="button"
                        disabled={busyPlanId === plan.id}
                        onClick={() => onSubmitDryRun(plan)}
                        className="min-h-7 rounded-md border border-amber-600 bg-amber-950 px-3 py-1.5 font-semibold text-amber-200 hover:bg-amber-900 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                      >
                        Registrar Dry-Run Verificado
                      </button>
                      <span className="text-[11px] text-slate-400">
                        O esperar ejecución pull del agente (<code>hostgrid-agent patch</code>).
                      </span>
                    </div>
                  )}

                  {plan.status === "PENDING_APPROVAL" && canApprove && (
                    <div className="space-y-2 border-t border-slate-800 pt-3">
                      {isCreator ? (
                        <div
                          role="status"
                          className="inline-flex items-center gap-1.5 rounded border border-amber-700 bg-amber-950 px-2.5 py-1.5 text-amber-200"
                        >
                          <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                          <span>
                            Bloqueo Maker-Checker: el creador del plan no puede auto-aprobarlo.
                          </span>
                        </div>
                      ) : (
                        <div className="flex flex-wrap items-end gap-2">
                          <label htmlFor={`rationale-${plan.id}`} className="sr-only">
                            Justificación de aprobación o rechazo
                          </label>
                          <input
                            id={`rationale-${plan.id}`}
                            type="text"
                            value={rationales[plan.id] ?? ""}
                            onChange={(e) =>
                              setRationales((prev) => ({ ...prev, [plan.id]: e.target.value }))
                            }
                            placeholder="Justificación auditable para WORM..."
                            className="min-w-[220px] flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 placeholder-slate-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                          />
                          {user?.mfa_enabled && (
                            <div>
                              <label
                                htmlFor={`stepup-decision-${plan.id}`}
                                className="mb-1 block text-[11px] font-medium text-sky-200"
                              >
                                Código Step-Up MFA (TOTP 6 dígitos o recuperación)
                              </label>
                              <input
                                id={`stepup-decision-${plan.id}`}
                                type="text"
                                inputMode="text"
                                autoComplete="one-time-code"
                                spellCheck={false}
                                maxLength={24}
                                value={stepUpCodes[plan.id] ?? ""}
                                onChange={(e) =>
                                  setStepUpCodes((prev) => ({
                                    ...prev,
                                    [plan.id]: e.target.value,
                                  }))
                                }
                                className="w-48 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                              />
                            </div>
                          )}
                          <button
                            type="button"
                            disabled={busyPlanId === plan.id}
                            onClick={() => {
                              void onDecision(
                                plan,
                                "approved",
                                rationales[plan.id] ?? "",
                                stepUpCodes[plan.id] ?? ""
                              ).then((ok) => {
                                if (ok) {
                                  setRationales((prev) => ({ ...prev, [plan.id]: "" }));
                                  setStepUpCodes((prev) => ({ ...prev, [plan.id]: "" }));
                                }
                              });
                            }}
                            className="inline-flex min-h-7 items-center gap-1 rounded-md bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300"
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Aprobar Plan</span>
                          </button>
                          <button
                            type="button"
                            disabled={busyPlanId === plan.id}
                            onClick={() => {
                              void onDecision(
                                plan,
                                "rejected",
                                rationales[plan.id] ?? "",
                                stepUpCodes[plan.id] ?? ""
                              ).then((ok) => {
                                if (ok) {
                                  setRationales((prev) => ({ ...prev, [plan.id]: "" }));
                                  setStepUpCodes((prev) => ({ ...prev, [plan.id]: "" }));
                                }
                              });
                            }}
                            className="inline-flex min-h-7 items-center gap-1 rounded-md border border-red-700 bg-red-950 px-3 py-1.5 font-semibold text-red-200 hover:bg-red-900 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                          >
                            <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Rechazar</span>
                          </button>
                        </div>
                      )}
                    </div>
                  )}

                  {plan.status === "APPROVED" && canOperate && (
                    <div className="flex flex-wrap items-end gap-2 border-t border-slate-800 pt-3">
                      {user?.mfa_enabled && (
                        <div>
                          <label
                            htmlFor={`stepup-exec-${plan.id}`}
                            className="mb-1 block text-[11px] font-medium text-sky-200"
                          >
                            Código Step-Up MFA (TOTP 6 dígitos o recuperación)
                          </label>
                          <input
                            id={`stepup-exec-${plan.id}`}
                            type="text"
                            inputMode="text"
                            autoComplete="one-time-code"
                            spellCheck={false}
                            maxLength={24}
                            value={stepUpCodes[plan.id] ?? ""}
                            onChange={(e) =>
                              setStepUpCodes((prev) => ({
                                ...prev,
                                [plan.id]: e.target.value,
                              }))
                            }
                            className="w-48 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                          />
                        </div>
                      )}
                      <button
                        type="button"
                        disabled={busyPlanId === plan.id}
                        onClick={() => {
                          void onStartCanary(plan.id, stepUpCodes[plan.id] ?? "").then((ok) => {
                            if (ok) {
                              setStepUpCodes((prev) => ({ ...prev, [plan.id]: "" }));
                            }
                          });
                        }}
                        className="inline-flex min-h-7 items-center gap-1.5 rounded-md bg-sky-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300"
                      >
                        <Play className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Iniciar Oleada Canario</span>
                      </button>
                    </div>
                  )}

                  {(plan.status === "CANARY_WAVE" || plan.status === "ROLLOUT_IN_PROGRESS") &&
                    canOperate && (
                      <div className="space-y-2 border-t border-slate-800 pt-3">
                        <div className="flex flex-wrap items-end gap-2">
                          <div>
                            <label htmlFor={`wave-healthy-${plan.id}`} className="mb-0.5 block text-[10px] text-slate-400">
                              Saludables
                            </label>
                            <input
                              id={`wave-healthy-${plan.id}`}
                              type="number"
                              min={0}
                              value={counts.healthy}
                              onChange={(e) =>
                                setWaveCounts((prev) => ({
                                  ...prev,
                                  [waveKey]: { ...counts, healthy: e.target.value },
                                }))
                              }
                              className="w-20 rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-100"
                            />
                          </div>
                          <div>
                            <label htmlFor={`wave-failed-${plan.id}`} className="mb-0.5 block text-[10px] text-slate-400">
                              Fallidos
                            </label>
                            <input
                              id={`wave-failed-${plan.id}`}
                              type="number"
                              min={0}
                              value={counts.failed}
                              onChange={(e) =>
                                setWaveCounts((prev) => ({
                                  ...prev,
                                  [waveKey]: { ...counts, failed: e.target.value },
                                }))
                              }
                              className="w-20 rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-100"
                            />
                          </div>
                          <div>
                            <label htmlFor={`wave-unreach-${plan.id}`} className="mb-0.5 block text-[10px] text-slate-400">
                              Inalcanzables
                            </label>
                            <input
                              id={`wave-unreach-${plan.id}`}
                              type="number"
                              min={0}
                              value={counts.unreachable}
                              onChange={(e) =>
                                setWaveCounts((prev) => ({
                                  ...prev,
                                  [waveKey]: { ...counts, unreachable: e.target.value },
                                }))
                              }
                              className="w-20 rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-100"
                            />
                          </div>
                          <button
                            type="button"
                            disabled={busyPlanId === plan.id}
                            onClick={() =>
                              onReportWave(plan, {
                                wave_number: plan.active_wave_number ?? 1,
                                healthy_hosts: Math.max(0, Number(counts.healthy) || 0),
                                failed_hosts: Math.max(0, Number(counts.failed) || 0),
                                unreachable_hosts: Math.max(0, Number(counts.unreachable) || 0),
                              })
                            }
                            className="min-h-7 rounded border border-sky-700 bg-sky-950 px-3 py-1 text-xs font-medium text-sky-200 hover:bg-sky-900 disabled:opacity-50"
                          >
                            Reportar Conteos Ola #{plan.active_wave_number ?? 1}
                          </button>
                          <button
                            type="button"
                            disabled={busyPlanId === plan.id}
                            onClick={() => triggerQuickWave(plan, false)}
                            className="inline-flex min-h-7 items-center gap-1 rounded-md bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Confirmar Ola #{plan.active_wave_number ?? 1} Saludable</span>
                          </button>
                          <button
                            type="button"
                            disabled={busyPlanId === plan.id}
                            onClick={() => triggerQuickWave(plan, true)}
                            className="inline-flex min-h-7 items-center gap-1 rounded-md border border-orange-700 bg-orange-950 px-3 py-1.5 font-semibold text-orange-200 hover:bg-orange-900 disabled:opacity-50"
                          >
                            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Activar Rollback Safe Mode</span>
                          </button>
                        </div>
                      </div>
                    )}

                  {canCancel && (
                    <div className="space-y-1.5 border-t border-slate-800 pt-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <label htmlFor={`cancel-reason-${plan.id}`} className="sr-only">
                          Motivo de cancelación
                        </label>
                        <input
                          id={`cancel-reason-${plan.id}`}
                          type="text"
                          value={cancelRationales[plan.id] ?? ""}
                          onChange={(e) => {
                            setCancelErrors((prev) => ({ ...prev, [plan.id]: null }));
                            setCancelRationales((prev) => ({ ...prev, [plan.id]: e.target.value }));
                          }}
                          placeholder="Motivo de cancelación (opcional, mín. 3 chars)..."
                          className="min-w-[200px] flex-1 rounded border border-slate-800 bg-slate-950 px-2.5 py-1 text-xs text-slate-200 placeholder-slate-400"
                        />
                        <button
                          type="button"
                          disabled={busyPlanId === plan.id}
                          onClick={() => {
                            const trimmed = (cancelRationales[plan.id] ?? "").trim();
                            if (trimmed.length > 0 && trimmed.length < 3) {
                              setCancelErrors((prev) => ({
                                ...prev,
                                [plan.id]:
                                  "El motivo de cancelación debe tener al menos 3 caracteres (o déjalo vacío).",
                              }));
                              return;
                            }
                            setCancelErrors((prev) => ({ ...prev, [plan.id]: null }));
                            const effectiveRationale = trimmed || "Plan cancelado por operador";
                            void onCancelPlan(plan, effectiveRationale).then((ok) => {
                              if (ok) {
                                setCancelRationales((prev) => ({ ...prev, [plan.id]: "" }));
                              }
                            });
                          }}
                          className="inline-flex min-h-7 items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                        >
                          <Ban className="h-3 w-3" aria-hidden="true" />
                          <span>Cancelar Plan</span>
                        </button>
                      </div>
                      {cancelErrors[plan.id] && (
                        <p role="alert" className="text-[11px] text-red-300">
                          {cancelErrors[plan.id]}
                        </p>
                      )}
                    </div>
                  )}

                  {plan.approvals.length > 0 && (
                    <div className="border-t border-slate-800 pt-2 text-[11px] text-slate-300">
                      {plan.approvals.map((a) => (
                        <p key={a.id}>
                          <strong className="font-mono uppercase">{a.decision}</strong> por{" "}
                          <span className="font-mono text-sky-300">{a.approver_username}</span>:{" "}
                          {a.rationale}
                        </p>
                      ))}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
          <PaginationBar
            label="planes de parcheo"
            total={total}
            limit={limit}
            offset={offset}
            disabled={loading}
            onPageChange={onPageChange}
          />
        </>
      )}
    </section>
  );
}
