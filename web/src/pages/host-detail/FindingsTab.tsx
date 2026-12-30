// SPDX-License-Identifier: GPL-3.0-only

import { useEffect, useState } from "react";
import { ApiError, hostGridApi } from "../../api/client";
import { SeverityBadge } from "../../components/Badges";
import { PaginationBar } from "../../components/PaginationBar";
import type { FindingItem } from "../../types/api";

const FINDINGS_LIMIT = 25;

interface FindingsTabProps {
  readonly snapshotId: string;
  readonly refreshNonce?: number;
}

export function FindingsTab({ snapshotId, refreshNonce = 0 }: FindingsTabProps) {
  const [findings, setFindings] = useState<readonly FindingItem[]>([]);
  const [total, setTotal] = useState(0);
  const [pageState, setPageState] = useState<{
    readonly snapshotId: string;
    readonly offset: number;
  }>({ snapshotId, offset: 0 });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<"executive" | "technical">("executive");
  const [severityFilter, setSeverityFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");

  const offset = pageState.snapshotId === snapshotId ? pageState.offset : 0;
  const setOffset = (nextOffset: number) => {
    setPageState({ snapshotId, offset: nextOffset });
  };

  useEffect(() => {
    if (!snapshotId) {
      setFindings([]);
      setTotal(0);
      setError(null);
      setLoading(false);
      return undefined;
    }
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    hostGridApi
      .listSnapshotFindings(
        snapshotId,
        severityFilter || undefined,
        categoryFilter || undefined,
        FINDINGS_LIMIT,
        offset,
        controller.signal
      )
      .then((res) => {
        setFindings(res.items ?? []);
        setTotal(typeof res.total === "number" ? res.total : (res.items ?? []).length);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setFindings([]);
        setTotal(0);
        setError(err instanceof ApiError ? err.detail : "Error cargando hallazgos del snapshot.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [snapshotId, severityFilter, categoryFilter, offset, refreshNonce]);

  return (
    <div className="mt-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex rounded-md border border-slate-700 bg-slate-950 p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setViewMode("executive")}
            aria-pressed={viewMode === "executive"}
            className={`min-h-6 rounded px-3 py-1 font-medium focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400 ${
              viewMode === "executive"
                ? "bg-sky-500 text-slate-950"
                : "text-slate-300 hover:text-slate-100"
            }`}
          >
            Vista Ejecutiva
          </button>
          <button
            type="button"
            onClick={() => setViewMode("technical")}
            aria-pressed={viewMode === "technical"}
            className={`min-h-6 rounded px-3 py-1 font-medium focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400 ${
              viewMode === "technical"
                ? "bg-sky-500 text-slate-950"
                : "text-slate-300 hover:text-slate-100"
            }`}
          >
            Vista Técnica
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filtrar por severidad"
            value={severityFilter}
            onChange={(e) => {
              setOffset(0);
              setSeverityFilter(e.target.value);
            }}
            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            <option value="">Todas las severidades</option>
            <option value="critical">Crítico</option>
            <option value="high">Alto</option>
            <option value="medium">Medio</option>
            <option value="low">Bajo</option>
            <option value="info">Info</option>
          </select>

          <select
            aria-label="Filtrar por categoría"
            value={categoryFilter}
            onChange={(e) => {
              setOffset(0);
              setCategoryFilter(e.target.value);
            }}
            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            <option value="">Todas las categorías</option>
            <option value="cve">CVE</option>
            <option value="hardening">Hardening</option>
            <option value="network">Red</option>
            <option value="kernel">Kernel / Sysctl</option>
            <option value="ssh">SSH</option>
            <option value="eol">EOL</option>
            <option value="service">Servicios</option>
          </select>
        </div>
      </div>

      {error ? (
        <div role="alert" className="rounded-md border border-red-800 bg-red-950 p-3 text-xs text-red-200">
          {error}
        </div>
      ) : loading ? (
        <p className="rounded-md border border-slate-800 bg-[#0f172a] p-4 text-xs text-slate-400">
          Cargando hallazgos deduplicados...
        </p>
      ) : findings.length === 0 ? (
        <p className="rounded-md border border-slate-800 bg-[#0f172a] p-4 text-xs text-slate-400">
          No hay hallazgos para el snapshot y filtro seleccionados.
        </p>
      ) : (
        <>
          <ul role="list" className="space-y-2.5">
            {findings.map((f) => (
              <li
                key={f.id}
                className="rounded-md border border-slate-800 bg-[#0f172a] p-3.5 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={f.severity} />
                    <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                      {f.source_tool}
                    </span>
                    <span className="rounded border border-slate-800 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                      {f.category}
                    </span>
                    <span className="font-semibold text-slate-100">{f.title}</span>
                  </div>
                  <span className="font-mono text-xs font-semibold text-sky-300 tabular-nums">
                    Riesgo {f.contextual_score.toFixed(1)}
                  </span>
                </div>

                <p className="mt-2 text-slate-300">{f.description}</p>
                <p className="mt-1.5 text-emerald-300">
                  <strong className="font-semibold">Remediación:</strong> {f.remediation}
                </p>

                {viewMode === "technical" && (
                  <div className="mt-3 space-y-2 border-t border-slate-800 pt-2.5">
                    <div className="flex flex-wrap gap-2 font-mono text-[11px] text-slate-400">
                      <span>Fingerprint: {f.fingerprint.slice(0, 16)}…</span>
                      <span>Regla: {f.rule_id}</span>
                      <span>Base: {f.base_severity}</span>
                    </div>
                    {f.contextual_factors.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {f.contextual_factors.map((fac) => (
                          <span
                            key={fac}
                            className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[11px] text-amber-200"
                          >
                            {fac}
                          </span>
                        ))}
                      </div>
                    )}
                    <pre className="overflow-x-auto rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-slate-200">
                      {JSON.stringify(f.evidence, null, 2)}
                    </pre>
                  </div>
                )}
              </li>
            ))}
          </ul>
          <PaginationBar
            label="hallazgos"
            total={total}
            limit={FINDINGS_LIMIT}
            offset={offset}
            disabled={loading}
            onPageChange={setOffset}
          />
        </>
      )}
    </div>
  );
}
