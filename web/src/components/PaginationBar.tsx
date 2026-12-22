// SPDX-License-Identifier: GPL-3.0-only

interface PaginationBarProps {
  readonly label: string;
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
  readonly disabled?: boolean;
  readonly onPageChange: (nextOffset: number) => void;
}

export function PaginationBar({
  label,
  total,
  limit,
  offset,
  disabled = false,
  onPageChange,
}: PaginationBarProps) {
  const safeLimit = Math.max(1, limit);
  const pageCount = Math.max(1, Math.ceil(total / safeLimit));
  const currentPage = Math.min(pageCount, Math.floor(offset / safeLimit) + 1);
  const start = total === 0 ? 0 : Math.min(total, offset + 1);
  const end = Math.min(total, offset + safeLimit);
  const hasPrev = offset > 0;
  const hasNext = offset + safeLimit < total;

  return (
    <nav
      aria-label={`Paginación de ${label}`}
      className="flex flex-wrap items-center justify-between gap-2 pt-2 text-xs text-slate-300"
    >
      <span aria-live="polite" className="font-mono text-[11px] text-slate-400 tabular-nums">
        Mostrando {start}–{end} de {total} · Página {currentPage} de {pageCount}
      </span>
      <div className="flex items-center gap-1.5">
        <button
          type="button"
          disabled={disabled || !hasPrev}
          onClick={() => onPageChange(Math.max(0, offset - safeLimit))}
          className="inline-flex min-h-7 min-w-7 pointer-coarse:min-h-[44px] pointer-coarse:min-w-[44px] items-center justify-center rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-40 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        >
          Anterior
        </button>
        <button
          type="button"
          disabled={disabled || !hasNext}
          onClick={() => onPageChange(offset + safeLimit)}
          className="inline-flex min-h-7 min-w-7 pointer-coarse:min-h-[44px] pointer-coarse:min-w-[44px] items-center justify-center rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-40 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        >
          Siguiente
        </button>
      </div>
    </nav>
  );
}
