// SPDX-License-Identifier: GPL-3.0-only

import { PaginationBar } from "../../components/PaginationBar";
import type { AuditLogItem } from "../../types/api";

interface WormAuditTableProps {
  readonly auditLogs: readonly AuditLogItem[];
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
  readonly loading: boolean;
  readonly onPageChange: (offset: number) => void;
}

export function WormAuditTable({
  auditLogs,
  total,
  limit,
  offset,
  loading,
  onPageChange,
}: WormAuditTableProps) {
  return (
    <details className="hg-disclosure rounded-md border border-slate-800 bg-[#0f172a] p-4">
      <summary className="text-sm font-semibold text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400">
        <span>Bitácora Inmutable WORM (Últimos {total || auditLogs.length} eventos SHA-256)</span>
      </summary>
      <div
        tabIndex={0}
        role="region"
        aria-labelledby="worm-audit-caption"
        className="hg-table-wrapper hg-scroller mt-3 rounded border border-slate-800"
      >
        <table className="hg-data-table text-left text-xs">
          <caption id="worm-audit-caption" className="sr-only">
            Registros recientes de la bitácora WORM encadenada por SHA-256
          </caption>
          <thead>
            <tr className="border-b border-slate-700 text-[11px] uppercase text-slate-300">
              <th scope="col" className="px-3 py-2 text-right">Seq</th>
              <th scope="col" className="px-3 py-2">Fecha UTC</th>
              <th scope="col" className="px-3 py-2">Actor</th>
              <th scope="col" className="px-3 py-2">Acción</th>
              <th scope="col" className="px-3 py-2">Detalles</th>
              <th scope="col" className="px-3 py-2">Hash SHA-256</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800 font-mono">
            {auditLogs.map((log) => (
              <tr key={log.id} className="hover:bg-slate-900/70">
                <th scope="row" className="px-3 py-2 text-right text-slate-200 tabular-nums">
                  #{log.seq_num}
                </th>
                <td data-label="Fecha UTC" className="px-3 py-2 text-slate-300 tabular-nums">
                  {log.occurred_at.slice(0, 19).replace("T", " ")}Z
                </td>
                <td data-label="Actor" className="px-3 py-2 text-sky-300">
                  {log.actor_username}
                </td>
                <td data-label="Acción" className="px-3 py-2 text-slate-100">
                  {log.action}
                </td>
                <td data-label="Detalles" className="px-3 py-2 text-slate-300">
                  {Object.keys(log.details ?? {}).length === 0 ? (
                    <span className="text-slate-400">—</span>
                  ) : (
                    <details>
                      <summary className="cursor-pointer text-[11px] text-sky-300">JSON</summary>
                      <pre
                        tabIndex={0}
                        className="mt-1 max-w-xs overflow-auto rounded border border-slate-800 bg-slate-950 p-1.5 text-[10px]"
                      >
                        {JSON.stringify(log.details, null, 2)}
                      </pre>
                    </details>
                  )}
                </td>
                <td data-label="Hash SHA-256" className="px-3 py-2 text-slate-400">
                  {log.record_hash.slice(0, 16)}…
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <PaginationBar
        label="bitácora WORM"
        total={total}
        limit={limit}
        offset={offset}
        disabled={loading}
        onPageChange={onPageChange}
      />
    </details>
  );
}
