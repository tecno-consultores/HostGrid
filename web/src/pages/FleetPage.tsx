// SPDX-License-Identifier: GPL-3.0-only

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { Pencil, RefreshCw, Trash2 } from "lucide-react";
import { ApiError, hostGridApi, type HostFilters } from "../api/client";
import { EolBadge, ModeBadge, RepoBadge } from "../components/Badges";
import { PaginationBar } from "../components/PaginationBar";
import { useAuth } from "../context/AuthContext";
import type {
  ConnectivityMode,
  EnvironmentType,
  FleetKpiSummary,
  HostListItem,
} from "../types/api";
import { closeModalDialog, openModalDialog } from "../utils/dialog";

const FLEET_PAGE_LIMIT = 25;

function formatDelta(delta: number | null): { text: string; cls: string } {
  if (delta === null || delta === 0) {
    return { text: "0", cls: "text-slate-400" };
  }
  if (delta > 0) {
    return { text: `+${delta} ▲`, cls: "text-emerald-300" };
  }
  return { text: `${delta} ▼`, cls: "text-red-300" };
}

export function FleetPage() {
  const { user } = useAuth();
  const canOperate = user?.role === "operator" || user?.role === "admin";
  const isAdmin = user?.role === "admin";

  const [hosts, setHosts] = useState<readonly HostListItem[]>([]);
  const [summary, setSummary] = useState<FleetKpiSummary | null>(null);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [searchInput, setSearchInput] = useState("");
  const [filters, setFilters] = useState<Required<HostFilters>>({
    search: "",
    os_family: "",
    eol_status: "",
    connectivity_mode: "",
    repo_access_ok: "",
  });

  const editDialogRef = useRef<HTMLDialogElement | null>(null);
  const [editTarget, setEditTarget] = useState<HostListItem | null>(null);
  const [editHostname, setEditHostname] = useState("");
  const [editEnv, setEditEnv] = useState<EnvironmentType>("prod");
  const [editMode, setEditMode] = useState<ConnectivityMode>("lan");
  const [editBusy, setEditBusy] = useState(false);
  const [editError, setEditError] = useState<string | null>(null);

  const deleteDialogRef = useRef<HTMLDialogElement | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<HostListItem | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  // Debounce search text cleanly without impure state updates inside functional updaters
  useEffect(() => {
    if (searchInput === filters.search) return undefined;
    const timer = window.setTimeout(() => {
      setOffset(0);
      setFilters((prev) => ({ ...prev, search: searchInput }));
    }, 200);
    return () => window.clearTimeout(timer);
  }, [searchInput, filters.search]);

  const loadHosts = useCallback(
    async (activeFilters: HostFilters, pageOffset: number, signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const page = await hostGridApi.listHosts(activeFilters, {
          limit: FLEET_PAGE_LIMIT,
          offset: pageOffset,
          signal,
        });
        if (page.items.length === 0 && page.total > 0 && pageOffset > 0) {
          setOffset(Math.max(0, pageOffset - FLEET_PAGE_LIMIT));
          return;
        }
        setHosts(page.items);
        setTotal(page.total);
        setSummary(page.summary ?? null);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setError(err instanceof ApiError ? err.detail : "Error cargando flota de servidores.");
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    []
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadHosts(filters, offset, controller.signal);
    return () => controller.abort();
  }, [filters, offset, refreshNonce, loadHosts]);

  const updateFilter = (patch: Partial<Required<HostFilters>>) => {
    setOffset(0);
    setFilters((prev) => ({ ...prev, ...patch }));
  };

  const openEditDialog = (host: HostListItem) => {
    setEditTarget(host);
    setEditHostname(host.hostname);
    setEditEnv((host.environment as EnvironmentType) || "prod");
    setEditMode(host.connectivity_mode);
    setEditError(null);
    openModalDialog(editDialogRef.current);
  };

  const handleSaveHost = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    if (!editTarget) return;
    setEditError(null);
    if (!editHostname.trim()) {
      setEditError("El hostname no puede estar vacío.");
      return;
    }
    setEditBusy(true);
    try {
      const updated = await hostGridApi.updateHost(editTarget.id, {
        hostname: editHostname.trim(),
        environment: editEnv,
        connectivity_mode: editMode,
      });
      setNotice(`Servidor "${updated.hostname}" actualizado.`);
      closeModalDialog(editDialogRef.current);
      setEditTarget(null);
      setEditError(null);
      setRefreshNonce((n) => n + 1);
    } catch (err) {
      setEditError(err instanceof ApiError ? err.detail : "Error actualizando servidor.");
    } finally {
      setEditBusy(false);
    }
  };

  const openDeleteDialog = (host: HostListItem) => {
    setDeleteTarget(host);
    openModalDialog(deleteDialogRef.current);
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    setError(null);
    try {
      await hostGridApi.deleteHost(deleteTarget.id);
      setNotice(`Servidor "${deleteTarget.hostname}" descomisionado.`);
      closeModalDialog(deleteDialogRef.current);
      setDeleteTarget(null);
      if (hosts.length === 1 && offset > 0) {
        setOffset(Math.max(0, offset - FLEET_PAGE_LIMIT));
      } else {
        setRefreshNonce((n) => n + 1);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Error eliminando servidor.");
      closeModalDialog(deleteDialogRef.current);
    } finally {
      setDeleteBusy(false);
    }
  };

  const fallbackEol = hosts.filter((h) => h.eol_status === "eol").length;
  const fallbackCrit = hosts.reduce((acc, h) => acc + h.critical_cves_count, 0);
  const scoredHosts = hosts.filter(
    (h): h is HostListItem & { last_hardening_index: number } => h.last_hardening_index !== null
  );
  const fallbackAvg =
    scoredHosts.length > 0
      ? Math.round(
          scoredHosts.reduce((acc, h) => acc + h.last_hardening_index, 0) /
            scoredHosts.length
        )
      : null;

  const totalHostsKpi = summary ? summary.total_hosts : total;
  const eolCountKpi = summary ? summary.eol_hosts : fallbackEol;
  const criticalCvesKpi = summary ? summary.total_critical_cves : fallbackCrit;
  const avgScoreKpi =
    summary !== null
      ? summary.avg_hardening_index !== null
        ? Math.round(summary.avg_hardening_index)
        : null
      : fallbackAvg;

  const colCount = canOperate ? 8 : 7;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-50">Vista de Flota</h1>
          <p className="text-xs text-slate-400">
            Postura consolidada de servidores Linux sin Internet, Relay DMZ, Air-Gapped y Agentless
          </p>
        </div>
        <button
          type="button"
          onClick={() => setRefreshNonce((n) => n + 1)}
          className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

      <section aria-label="Resumen de flota" className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="rounded-md border border-slate-800 bg-[#0f172a] p-3.5">
          <p className="text-xs text-slate-400">Servidores monitoreados</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-slate-50 tabular-nums">
            {totalHostsKpi}
          </p>
        </div>
        <div className="rounded-md border border-slate-800 bg-[#0f172a] p-3.5">
          <p className="text-xs text-slate-400">Sistemas fuera de soporte (EOL)</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-red-300 tabular-nums">
            {eolCountKpi}
          </p>
        </div>
        <div className="rounded-md border border-slate-800 bg-[#0f172a] p-3.5">
          <p className="text-xs text-slate-400">CVEs críticos activos</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-orange-300 tabular-nums">
            {criticalCvesKpi}
          </p>
        </div>
        <div className="rounded-md border border-slate-800 bg-[#0f172a] p-3.5">
          <p className="text-xs text-slate-400">Índice Lynis promedio</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-sky-300 tabular-nums">
            {avgScoreKpi !== null ? `${avgScoreKpi}/100` : "—"}
          </p>
        </div>
      </section>

      <section
        aria-label="Filtros de flota"
        className="grid grid-cols-1 gap-2.5 rounded-md border border-slate-800 bg-[#0f172a] p-3 md:grid-cols-5"
      >
        <div>
          <label htmlFor="flt-search" className="mb-1 block text-[11px] font-medium text-slate-400">
            Buscar hostname
          </label>
          <input
            id="flt-search"
            type="search"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="srv-prod-..."
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 placeholder-slate-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          />
        </div>
        <div>
          <label htmlFor="flt-os" className="mb-1 block text-[11px] font-medium text-slate-400">
            Distribución
          </label>
          <select
            id="flt-os"
            value={filters.os_family}
            onChange={(e) => updateFilter({ os_family: e.target.value })}
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            <option value="">Todas</option>
            <option value="debian">Debian</option>
            <option value="ubuntu">Ubuntu</option>
            <option value="centos">CentOS</option>
            <option value="rhel">RHEL</option>
            <option value="alpine">Alpine</option>
            <option value="suse">SUSE</option>
            <option value="other">Otro / UNIX</option>
          </select>
        </div>
        <div>
          <label htmlFor="flt-eol" className="mb-1 block text-[11px] font-medium text-slate-400">
            Estado EOL
          </label>
          <select
            id="flt-eol"
            value={filters.eol_status}
            onChange={(e) => updateFilter({ eol_status: e.target.value })}
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            <option value="">Todos</option>
            <option value="eol">EOL (Fuera de soporte)</option>
            <option value="approaching_eol">Próximo a EOL</option>
            <option value="supported">Soportado</option>
            <option value="unknown">Desconocido</option>
          </select>
        </div>
        <div>
          <label htmlFor="flt-mode" className="mb-1 block text-[11px] font-medium text-slate-400">
            Conectividad
          </label>
          <select
            id="flt-mode"
            value={filters.connectivity_mode}
            onChange={(e) => updateFilter({ connectivity_mode: e.target.value })}
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            <option value="">Todos</option>
            <option value="lan">LAN Pull</option>
            <option value="relay">Relay DMZ</option>
            <option value="airgapped">Air-Gapped</option>
            <option value="agentless">Agentless SSH</option>
          </select>
        </div>
        <div>
          <label htmlFor="flt-repo" className="mb-1 block text-[11px] font-medium text-slate-400">
            Acceso a repositorios
          </label>
          <select
            id="flt-repo"
            value={filters.repo_access_ok}
            onChange={(e) => updateFilter({ repo_access_ok: e.target.value })}
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            <option value="">Todos</option>
            <option value="true">Con acceso (OK)</option>
            <option value="false">Sin acceso</option>
          </select>
        </div>
      </section>

      {error && (
        <div role="alert" className="rounded-md border border-red-800 bg-red-950 p-3 text-sm text-red-200">
          {error}
        </div>
      )}
      {notice && (
        <div role="status" aria-live="polite" className="rounded-md border border-emerald-700 bg-emerald-950 p-3 text-xs text-emerald-100">
          {notice}
        </div>
      )}

      <div
        tabIndex={0}
        role="region"
        aria-labelledby="fleet-table-caption"
        className="hg-table-wrapper hg-scroller rounded-md border border-slate-800 bg-[#0f172a]"
      >
        <table className="hg-data-table text-left text-xs">
          <caption id="fleet-table-caption" className="sr-only">
            Tabla de flota de servidores monitoreados en HostGrid
          </caption>
          <thead>
            <tr className="border-b border-slate-700 text-[11px] uppercase tracking-wider text-slate-300">
              <th scope="col" className="px-3 py-2.5">Hostname</th>
              <th scope="col" className="px-3 py-2.5">SO &amp; EOL</th>
              <th scope="col" className="px-3 py-2.5">Modo</th>
              <th scope="col" className="px-3 py-2.5 text-right">Lynis / Tendencia</th>
              <th scope="col" className="px-3 py-2.5 text-right">CVEs Crít. / Altos</th>
              <th scope="col" className="px-3 py-2.5">Repositorios</th>
              <th scope="col" className="px-3 py-2.5">Última sincronización</th>
              {canOperate && <th scope="col" className="px-3 py-2.5">Acciones</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {loading ? (
              <tr>
                <td colSpan={colCount} className="px-3 py-6 text-center text-slate-400">
                  Cargando inventario de flota...
                </td>
              </tr>
            ) : hosts.length === 0 ? (
              <tr>
                <td colSpan={colCount} className="px-3 py-6 text-center text-slate-400">
                  No se encontraron servidores con los filtros actuales. Enrola un agente o importa un{" "}
                  <Link to="/import" className="text-sky-300 underline">
                    archivo .bundle air-gapped
                  </Link>
                  .
                </td>
              </tr>
            ) : (
              hosts.map((host) => {
                const delta = formatDelta(host.last_hardening_delta);
                return (
                  <tr key={host.id} className="hover:bg-slate-900/80">
                    <th scope="row" className="px-3 py-2.5 font-mono font-medium text-sky-300">
                      <Link to={`/hosts/${host.id}`} className="hover:underline">
                        {host.hostname}
                      </Link>
                      <div className="font-sans text-[11px] font-normal text-slate-400">
                        {host.environment.toUpperCase()} · {host.arch} · {host.init_system}
                      </div>
                    </th>
                    <td data-label="SO & EOL" className="px-3 py-2.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-slate-100">
                          {host.os_name} {host.os_version}
                        </span>
                        <EolBadge status={host.eol_status} />
                      </div>
                    </td>
                    <td data-label="Modo" className="px-3 py-2.5">
                      <ModeBadge mode={host.connectivity_mode} />
                    </td>
                    <td data-label="Lynis / Tendencia" className="px-3 py-2.5 text-right font-mono tabular-nums">
                      <span className="text-sm font-semibold text-slate-100">
                        {host.last_hardening_index ?? "—"}
                      </span>
                      <span className={`ml-2 text-[11px] ${delta.cls}`}>{delta.text}</span>
                    </td>
                    <td data-label="CVEs Crít. / Altos" className="px-3 py-2.5 text-right font-mono tabular-nums">
                      <span className="font-semibold text-red-300">{host.critical_cves_count}</span>
                      <span className="mx-1 text-slate-400">/</span>
                      <span className="font-semibold text-orange-300">{host.high_cves_count}</span>
                    </td>
                    <td data-label="Repositorios" className="px-3 py-2.5">
                      <div className="flex flex-wrap items-center gap-1">
                        <RepoBadge ok={host.repo_access_ok} />
                        {host.gpg_verified === false && (
                          <span className="rounded border border-amber-700 bg-amber-950 px-1.5 py-0.5 text-[10px] font-medium text-amber-200">
                            GPG sin verificar
                          </span>
                        )}
                      </div>
                    </td>
                    <td data-label="Última sincronización" className="px-3 py-2.5 font-mono text-[11px] text-slate-300 tabular-nums">
                      {host.last_seen_at ? host.last_seen_at.replace("T", " ").slice(0, 19) + "Z" : "—"}
                    </td>
                    {canOperate && (
                      <td data-label="Acciones" className="px-3 py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <button
                            type="button"
                            aria-label={`Editar ${host.hostname}`}
                            onClick={() => openEditDialog(host)}
                            className="inline-flex min-h-6 min-w-6 pointer-coarse:min-h-[44px] items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                          >
                            <Pencil className="h-3 w-3" aria-hidden="true" />
                            <span>Editar</span>
                          </button>
                          {isAdmin && (
                            <button
                              type="button"
                              aria-label={`Eliminar ${host.hostname}`}
                              onClick={() => openDeleteDialog(host)}
                              className="inline-flex min-h-6 min-w-6 pointer-coarse:min-h-[44px] items-center gap-1 rounded border border-red-800 bg-red-950 px-2 py-1 text-[11px] text-red-200 hover:bg-red-900 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                            >
                              <Trash2 className="h-3 w-3" aria-hidden="true" />
                              <span>Eliminar</span>
                            </button>
                          )}
                        </div>
                      </td>
                    )}
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      <PaginationBar
        label="flota de servidores"
        total={total}
        limit={FLEET_PAGE_LIMIT}
        offset={offset}
        disabled={loading}
        onPageChange={setOffset}
      />

      <dialog
        ref={editDialogRef}
        onClose={() => {
          setEditTarget(null);
          setEditError(null);
        }}
        aria-labelledby="edit-host-title"
        className="w-full max-w-md rounded-lg border border-slate-700 bg-[#0f172a] p-5 text-slate-100 shadow-xl"
      >
        <h2 id="edit-host-title" className="text-base font-semibold text-slate-50">
          Editar servidor {editTarget?.hostname}
        </h2>
        <form method="post" onSubmit={(e) => void handleSaveHost(e)} className="mt-4 space-y-3">
          {editError && (
            <div role="alert" className="rounded border border-red-800 bg-red-950 p-2 text-xs text-red-200">
              {editError}
            </div>
          )}
          <div>
            <label htmlFor="edit-host-name" className="mb-1 block text-xs font-medium text-slate-300">
              Hostname del servidor
            </label>
            <input
              id="edit-host-name"
              type="text"
              required
              data-autofocus=""
              value={editHostname}
              onChange={(e) => setEditHostname(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            />
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label htmlFor="edit-host-env" className="mb-1 block text-xs font-medium text-slate-300">
                Entorno
              </label>
              <select
                id="edit-host-env"
                value={editEnv}
                onChange={(e) => setEditEnv(e.target.value as EnvironmentType)}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
              >
                <option value="prod">prod</option>
                <option value="dmz">dmz</option>
                <option value="staging">staging</option>
                <option value="dev">dev</option>
              </select>
            </div>
            <div>
              <label htmlFor="edit-host-mode" className="mb-1 block text-xs font-medium text-slate-300">
                Conectividad
              </label>
              <select
                id="edit-host-mode"
                value={editMode}
                onChange={(e) => setEditMode(e.target.value as ConnectivityMode)}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
              >
                <option value="lan">LAN Pull</option>
                <option value="relay">Relay DMZ</option>
                <option value="airgapped">Air-Gapped</option>
                <option value="agentless">Agentless SSH</option>
              </select>
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => closeModalDialog(editDialogRef.current)}
              className="min-h-7 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
            >
              Cancelar
            </button>
            <button
              type="submit"
              disabled={editBusy}
              className="min-h-7 rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
            >
              {editBusy ? "Guardando..." : "Guardar cambios"}
            </button>
          </div>
        </form>
      </dialog>

      <dialog
        ref={deleteDialogRef}
        onClose={() => setDeleteTarget(null)}
        aria-labelledby="delete-host-title"
        className="w-full max-w-md rounded-lg border border-red-800 bg-[#0f172a] p-5 text-slate-100 shadow-xl"
      >
        <h2 id="delete-host-title" className="text-base font-semibold text-slate-50">
          Descomisionar servidor {deleteTarget?.hostname}
        </h2>
        <p className="mt-2 text-xs text-slate-300">
          Esta acción eliminará el servidor y sus snapshots dependientes. El evento quedará registrado
          en la bitácora inmutable WORM.
        </p>
        <div className="mt-4 flex justify-end gap-2">
          <button
            type="button"
            autoFocus
            data-autofocus=""
            onClick={() => closeModalDialog(deleteDialogRef.current)}
            className="min-h-7 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            Cancelar
          </button>
          <button
            type="button"
            disabled={deleteBusy}
            onClick={() => void handleConfirmDelete()}
            className="min-h-7 rounded bg-red-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-600 disabled:opacity-50"
          >
            {deleteBusy ? "Eliminando..." : "Confirmar eliminación"}
          </button>
        </div>
      </dialog>
    </div>
  );
}
