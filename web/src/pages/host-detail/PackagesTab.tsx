// SPDX-License-Identifier: GPL-3.0-only

import { useEffect, useState } from "react";
import { ApiError, hostGridApi } from "../../api/client";
import { PaginationBar } from "../../components/PaginationBar";
import type { PackageRecord } from "../../types/api";

const PACKAGES_LIMIT = 50;

interface PackagesTabProps {
  readonly hostId: string;
  readonly hostname: string;
  readonly latestSnapshotAt: string | null;
  readonly refreshNonce?: number;
}

export function PackagesTab({
  hostId,
  hostname,
  latestSnapshotAt,
  refreshNonce = 0,
}: PackagesTabProps) {
  const [packages, setPackages] = useState<readonly PackageRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [queryState, setQueryState] = useState<{
    readonly hostId: string;
    readonly searchInput: string;
    readonly debouncedSearch: string;
    readonly offset: number;
  }>({ hostId, searchInput: "", debouncedSearch: "", offset: 0 });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const searchInput = queryState.hostId === hostId ? queryState.searchInput : "";
  const debouncedSearch = queryState.hostId === hostId ? queryState.debouncedSearch : "";
  const offset = queryState.hostId === hostId ? queryState.offset : 0;

  useEffect(() => {
    const trimmed = searchInput.trim();
    if (trimmed === debouncedSearch) return undefined;
    const timer = window.setTimeout(() => {
      setQueryState({
        hostId,
        searchInput,
        debouncedSearch: trimmed,
        offset: 0,
      });
    }, 200);
    return () => window.clearTimeout(timer);
  }, [hostId, searchInput, debouncedSearch]);

  useEffect(() => {
    if (!hostId) return undefined;
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    hostGridApi
      .listHostPackages(hostId, debouncedSearch || undefined, PACKAGES_LIMIT, offset, controller.signal)
      .then((res) => {
        setPackages(res.items ?? []);
        setTotal(typeof res.total === "number" ? res.total : (res.items ?? []).length);
      })
      .catch((err) => {
        if (controller.signal.aborted || (err instanceof DOMException && err.name === "AbortError")) {
          return;
        }
        setPackages([]);
        setTotal(0);
        setError(err instanceof ApiError ? err.detail : "Error cargando paquetes SBOM.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [hostId, debouncedSearch, offset, refreshNonce]);

  return (
    <div className="mt-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <input
          type="search"
          aria-label="Filtrar paquetes instalados"
          value={searchInput}
          onChange={(e) =>
            setQueryState({
              hostId,
              searchInput: e.target.value,
              debouncedSearch,
              offset,
            })
          }
          placeholder="Filtrar paquete (ej. openssh-server, openssl)..."
          className="w-full max-w-sm rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        />
        <p className="text-[11px] text-slate-400">
          SBOM correspondiente al último snapshot registrado
          {latestSnapshotAt ? ` (${latestSnapshotAt.slice(0, 19).replace("T", " ")}Z)` : ""}.
        </p>
      </div>

      {error && (
        <div role="alert" className="rounded-md border border-red-800 bg-red-950 p-3 text-xs text-red-200">
          {error}
        </div>
      )}

      <div
        tabIndex={0}
        role="region"
        aria-labelledby="pkg-table-caption"
        className="hg-table-wrapper hg-scroller rounded-md border border-slate-800 bg-[#0f172a]"
      >
        <table className="hg-data-table text-left text-xs">
          <caption id="pkg-table-caption" className="sr-only">
            Paquetes SBOM instalados en {hostname}
          </caption>
          <thead>
            <tr className="border-b border-slate-700 text-[11px] uppercase text-slate-300">
              <th scope="col" className="px-3 py-2">Paquete</th>
              <th scope="col" className="px-3 py-2">Fuente</th>
              <th scope="col" className="px-3 py-2">Versión</th>
              <th scope="col" className="px-3 py-2">Gestor</th>
              <th scope="col" className="px-3 py-2">Arch</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800 font-mono">
            {loading ? (
              <tr>
                <td colSpan={5} className="px-3 py-4 text-center font-sans text-slate-400">
                  Cargando inventario SBOM...
                </td>
              </tr>
            ) : packages.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-3 py-4 text-center font-sans text-slate-400">
                  No se encontraron paquetes para el filtro actual.
                </td>
              </tr>
            ) : (
              packages.map((pkg, idx) => (
                <tr key={`${pkg.name}-${pkg.version}-${idx}`} className="hover:bg-slate-900/70">
                  <th scope="row" className="px-3 py-2 text-slate-100">{pkg.name}</th>
                  <td data-label="Fuente" className="px-3 py-2 text-slate-300">
                    {pkg.source_package ?? "—"}
                  </td>
                  <td data-label="Versión" className="px-3 py-2 text-sky-300">
                    {pkg.epoch ? `${pkg.epoch}:` : ""}
                    {pkg.version}
                    {pkg.release ? `-${pkg.release}` : ""}
                  </td>
                  <td data-label="Gestor" className="px-3 py-2 text-slate-300">
                    {pkg.package_manager}
                  </td>
                  <td data-label="Arch" className="px-3 py-2 text-slate-400">{pkg.arch}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <PaginationBar
        label="paquetes SBOM"
        total={total}
        limit={PACKAGES_LIMIT}
        offset={offset}
        disabled={loading}
        onPageChange={(nextOffset) =>
          setQueryState({
            hostId,
            searchInput,
            debouncedSearch,
            offset: nextOffset,
          })
        }
      />
    </div>
  );
}
