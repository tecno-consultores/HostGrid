// SPDX-License-Identifier: GPL-3.0-only

import { useEffect, useState } from "react";
import { ApiError, hostGridApi } from "../../api/client";
import { SeverityBadge } from "../../components/Badges";
import type { DriftResponse } from "../../types/api";

interface DriftTabProps {
  readonly snapshotId: string;
  readonly refreshNonce?: number;
}

export function DriftTab({ snapshotId, refreshNonce = 0 }: DriftTabProps) {
  const [drift, setDrift] = useState<DriftResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!snapshotId) {
      setDrift(null);
      setError(null);
      setLoading(false);
      return undefined;
    }
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    hostGridApi
      .getSnapshotDrift(snapshotId, controller.signal)
      .then((res) => {
        if (res && res.summary && Array.isArray(res.items)) {
          setDrift(res);
        } else {
          setDrift(null);
        }
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setDrift(null);
        setError(err instanceof ApiError ? err.detail : "Error consultando drift del snapshot.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [snapshotId, refreshNonce]);

  return (
    <div className="mt-4 space-y-3">
      {error ? (
        <div role="alert" className="rounded-md border border-red-800 bg-red-950 p-3 text-xs text-red-200">
          {error}
        </div>
      ) : loading ? (
        <p className="text-xs text-slate-400">Calculando deriva entre snapshots...</p>
      ) : !drift ? (
        <p className="text-xs text-slate-400">Sin datos de drift disponibles.</p>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded border border-slate-800 bg-[#0f172a] p-3">
              <p className="text-[11px] text-slate-400">Nuevos</p>
              <p className="font-mono text-xl font-semibold text-red-300 tabular-nums">
                +{drift.summary.new ?? 0}
              </p>
            </div>
            <div className="rounded border border-slate-800 bg-[#0f172a] p-3">
              <p className="text-[11px] text-slate-400">Resueltos</p>
              <p className="font-mono text-xl font-semibold text-emerald-300 tabular-nums">
                -{drift.summary.resolved ?? 0}
              </p>
            </div>
            <div className="rounded border border-slate-800 bg-[#0f172a] p-3">
              <p className="text-[11px] text-slate-400">Persistentes</p>
              <p className="font-mono text-xl font-semibold text-slate-200 tabular-nums">
                {drift.summary.persisted ?? 0}
              </p>
            </div>
            <div className="rounded border border-slate-800 bg-[#0f172a] p-3">
              <p className="text-[11px] text-slate-400">Delta Puntaje Lynis</p>
              <p className="font-mono text-xl font-semibold text-sky-300 tabular-nums">
                {drift.hardening_index_delta === null
                  ? "N/D"
                  : drift.hardening_index_delta > 0
                    ? `+${drift.hardening_index_delta}`
                    : String(drift.hardening_index_delta)}
              </p>
            </div>
          </div>

          <ul role="list" className="space-y-2">
            {drift.items.map((item) => (
              <li
                key={`${item.status}-${item.fingerprint}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-[#0f172a] px-3 py-2 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded border px-1.5 py-0.5 font-mono text-[11px] uppercase ${
                      item.status === "new"
                        ? "border-red-700 bg-red-950 text-red-200"
                        : item.status === "resolved"
                          ? "border-emerald-700 bg-emerald-950 text-emerald-200"
                          : "border-slate-700 bg-slate-900 text-slate-300"
                    }`}
                  >
                    {item.status}
                  </span>
                  <SeverityBadge severity={item.severity} />
                  <span className="text-slate-100">{item.title}</span>
                </div>
                <span className="font-mono text-[11px] text-slate-400">{item.category}</span>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}
