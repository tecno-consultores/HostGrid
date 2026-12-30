// SPDX-License-Identifier: GPL-3.0-only

import { type RefObject } from "react";
import type { PatchPlanItem } from "../../types/api";

interface PatchPlanDetailDialogProps {
  readonly dialogRef: RefObject<HTMLDialogElement>;
  readonly plan: PatchPlanItem | null;
  readonly loading: boolean;
  readonly hostNameById: ReadonlyMap<string, string>;
  readonly onClose: () => void;
}

export function PatchPlanDetailDialog({
  dialogRef,
  plan,
  loading,
  hostNameById,
  onClose,
}: PatchPlanDetailDialogProps) {
  return (
    <dialog
      ref={dialogRef}
      onClose={onClose}
      aria-labelledby="plan-detail-title"
      className="w-full max-w-2xl rounded-lg border border-slate-700 bg-[#0f172a] p-5 text-slate-100 shadow-xl"
    >
      <div className="flex items-start justify-between gap-2">
        <h2 id="plan-detail-title" className="text-base font-semibold text-slate-50">
          {plan ? `Detalle de Plan: ${plan.title}` : "Detalle de Plan de Parcheo"}
        </h2>
        <button
          type="button"
          data-autofocus=""
          onClick={onClose}
          className="min-h-7 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        >
          Cerrar
        </button>
      </div>

      {loading || !plan ? (
        <p className="mt-4 text-xs text-slate-400">Cargando detalle del plan...</p>
      ) : (
        <div className="mt-4 space-y-3 text-xs">
          <div className="grid grid-cols-2 gap-2 rounded border border-slate-800 bg-slate-950 p-3 font-mono text-[11px]">
            <span>Estado: {plan.status}</span>
            <span>Maker: {plan.created_by_username}</span>
            <span>Paquetes: {plan.packages.join(", ")}</span>
            <span>Canario: {plan.canary_percent}%</span>
          </div>

          <div>
            <h3 className="mb-1 text-xs font-semibold text-slate-200">Servidores objetivo</h3>
            <p className="font-mono text-[11px] text-slate-300">
              {plan.target_host_ids.map((id) => hostNameById.get(id) ?? id).join(", ")}
            </p>
          </div>

          <div>
            <h3 className="mb-1 text-xs font-semibold text-slate-200">Reporte Dry-Run</h3>
            <pre className="hg-scroller max-h-40 overflow-auto rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-slate-200">
              {JSON.stringify(plan.dry_run_report ?? {}, null, 2)}
            </pre>
          </div>

          <div>
            <h3 className="mb-1 text-xs font-semibold text-slate-200">
              Reportes de Oleadas ({plan.wave_reports.length})
            </h3>
            <pre className="hg-scroller max-h-40 overflow-auto rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-slate-200">
              {JSON.stringify(plan.wave_reports, null, 2)}
            </pre>
          </div>

          {plan.approvals.length > 0 && (
            <div>
              <h3 className="mb-1 text-xs font-semibold text-slate-200">
                Historial Maker-Checker
              </h3>
              <ul className="space-y-1 text-[11px] text-slate-300">
                {plan.approvals.map((a) => (
                  <li key={a.id}>
                    <strong className="font-mono uppercase">{a.decision}</strong> por{" "}
                    <span className="font-mono text-sky-300">{a.approver_username}</span>:{" "}
                    {a.rationale}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </dialog>
  );
}
