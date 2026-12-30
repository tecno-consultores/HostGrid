// SPDX-License-Identifier: GPL-3.0-only

import { Link } from "react-router-dom";
import { ArrowLeft, Download, RefreshCw, ShieldOff } from "lucide-react";
import { EolBadge, ModeBadge, RepoBadge } from "../../components/Badges";
import type { HostDetailResponse, SnapshotSummary } from "../../types/api";

interface HostHeaderCardProps {
  readonly host: HostDetailResponse;
  readonly snapshots: readonly SnapshotSummary[];
  readonly selectedSnapshotId: string;
  readonly canOperate: boolean;
  readonly refreshing?: boolean;
  readonly onRefresh?: () => void;
  readonly onSelectSnapshot: (snapshotId: string) => void;
  readonly onDownloadJson: () => void;
  readonly onDownloadSarif: () => void;
  readonly onDownloadMarkdown: () => void;
  readonly onDownloadHtml: () => void;
  readonly onOpenRevoke: () => void;
}

export function HostHeaderCard({
  host,
  snapshots,
  selectedSnapshotId,
  canOperate,
  refreshing = false,
  onRefresh,
  onSelectSnapshot,
  onDownloadJson,
  onDownloadSarif,
  onDownloadMarkdown,
  onDownloadHtml,
  onOpenRevoke,
}: HostHeaderCardProps) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div className="space-y-1">
        <Link
          to="/"
          className="inline-flex items-center gap-1 text-xs text-sky-300 hover:underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          Volver a Flota
        </Link>
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="font-mono text-xl font-semibold text-slate-50">{host.hostname}</h1>
          <EolBadge status={host.eol_status} />
          <ModeBadge mode={host.connectivity_mode} />
          <RepoBadge ok={host.repo_access_ok} />
          {host.gpg_verified === false && (
            <span className="inline-flex items-center rounded border border-amber-700 bg-amber-950 px-2 py-0.5 font-mono text-[11px] font-semibold text-amber-200">
              GPG sin verificar
            </span>
          )}
          {host.has_active_credential === false && (
            <span className="inline-flex items-center rounded border border-red-700 bg-red-950 px-2 py-0.5 font-mono text-[11px] font-semibold text-red-200">
              Credencial revocada
            </span>
          )}
        </div>
        <p className="font-mono text-xs text-slate-400">
          {host.os_name} {host.os_version} · Kernel {host.kernel_version} · {host.arch} · Init:{" "}
          {host.init_system}
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {snapshots.length > 0 && (
          <label className="flex items-center gap-2 text-xs text-slate-300">
            <span>Snapshot:</span>
            <select
              value={selectedSnapshotId}
              onChange={(e) => onSelectSnapshot(e.target.value)}
              className="rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            >
              {snapshots.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.collected_at.slice(0, 19).replace("T", " ")}Z (Lynis {s.hardening_index ?? "N/D"})
                </option>
              ))}
            </select>
          </label>
        )}
        {onRefresh && (
          <button
            type="button"
            onClick={onRefresh}
            disabled={refreshing}
            className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Actualizar</span>
          </button>
        )}
        <button
          type="button"
          onClick={onDownloadJson}
          disabled={!host.latest_snapshot_id}
          className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Exportar JSON</span>
        </button>
        <button
          type="button"
          onClick={onDownloadSarif}
          disabled={!host.latest_snapshot_id}
          className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Exportar SARIF</span>
        </button>
        <button
          type="button"
          onClick={onDownloadMarkdown}
          disabled={!host.latest_snapshot_id}
          className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Exportar Markdown</span>
        </button>
        <button
          type="button"
          onClick={onDownloadHtml}
          disabled={!host.latest_snapshot_id}
          className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded-md border border-sky-700 bg-sky-950 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-900 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Reporte Ejecutivo HTML</span>
        </button>
        {canOperate && (
          <button
            type="button"
            onClick={onOpenRevoke}
            disabled={host.has_active_credential === false}
            className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded-md border border-red-700 bg-red-950 px-3 py-1.5 text-xs font-medium text-red-200 hover:bg-red-900 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Revocar credencial</span>
          </button>
        )}
      </div>
    </div>
  );
}
