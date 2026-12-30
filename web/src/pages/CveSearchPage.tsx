// SPDX-License-Identifier: GPL-3.0-only

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { CalendarClock, Database, RefreshCw, Search } from "lucide-react";
import { ApiError, hostGridApi } from "../api/client";
import { EolBadge, SeverityBadge } from "../components/Badges";
import { PaginationBar } from "../components/PaginationBar";
import { useAuth } from "../context/AuthContext";
import type {
  BackgroundJobItem,
  CveAdvisoryIn,
  CveFeedFormat,
  CveFeedImportResponse,
  CveSearchResponse,
  EolCatalogEntryInput,
  EolCatalogImportResponse,
  EolCatalogItem,
  EolFleetReevaluateResponse,
  FleetRescanResponse,
} from "../types/api";

type UiFeedFormat = CveFeedFormat | "normalized";

const PAGE_LIMIT = 25;

export function CveSearchPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const [query, setQuery] = useState("");
  const [result, setResult] = useState<CveSearchResponse | null>(null);
  const [resultOffset, setResultOffset] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [feedFormat, setFeedFormat] = useState<UiFeedFormat>("osv");
  const [feedEcosystem, setFeedEcosystem] = useState("");
  const [feedPayload, setFeedPayload] = useState("");
  const [rescanOnImport, setRescanOnImport] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [syncResult, setSyncResult] = useState<CveFeedImportResponse | null>(null);
  const [normalizedSyncCount, setNormalizedSyncCount] = useState<number | null>(null);
  const [rescanResult, setRescanResult] = useState<FleetRescanResponse | null>(null);
  const [asyncJob, setAsyncJob] = useState<BackgroundJobItem | null>(null);

  const [eolLoaded, setEolLoaded] = useState(false);
  const [eolLoading, setEolLoading] = useState(false);
  const [eolError, setEolError] = useState<string | null>(null);
  const [eolFamilyFilter, setEolFamilyFilter] = useState("");
  const [eolItems, setEolItems] = useState<readonly EolCatalogItem[]>([]);
  const [eolTotal, setEolTotal] = useState(0);
  const [eolOffset, setEolOffset] = useState(0);
  const [eolJsonPayload, setEolJsonPayload] = useState("");
  const [eolReevaluate, setEolReevaluate] = useState(true);
  const [eolSaving, setEolSaving] = useState(false);
  const [eolImportResult, setEolImportResult] = useState<EolCatalogImportResponse | null>(null);
  const [eolReevalResult, setEolReevalResult] = useState<EolFleetReevaluateResponse | null>(null);

  const searchAbortRef = useRef<AbortController | null>(null);
  const eolAbortRef = useRef<AbortController | null>(null);
  const manualJobAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      searchAbortRef.current?.abort();
      eolAbortRef.current?.abort();
      manualJobAbortRef.current?.abort();
    };
  }, []);

  const loadEolCatalog = useCallback(async (familyFilter: string, offset = 0) => {
    eolAbortRef.current?.abort();
    const controller = new AbortController();
    eolAbortRef.current = controller;
    setEolLoading(true);
    setEolError(null);
    try {
      const res = await hostGridApi.listEolCatalog(
        familyFilter,
        PAGE_LIMIT,
        offset,
        controller.signal
      );
      setEolItems(res.items);
      setEolTotal(res.total);
      setEolOffset(offset);
      setEolLoaded(true);
    } catch (err) {
      if (controller.signal.aborted) return;
      setEolError(err instanceof ApiError ? err.detail : "Error cargando catálogo EOL offline.");
    } finally {
      if (!controller.signal.aborted) setEolLoading(false);
    }
  }, []);

  const handleEolImport = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    if (!eolJsonPayload.trim()) return;
    setEolSaving(true);
    setEolError(null);
    setEolImportResult(null);
    try {
      const parsed: unknown = JSON.parse(eolJsonPayload);
      const entries = (
        Array.isArray(parsed)
          ? parsed
          : (parsed as { entries?: unknown }).entries
      ) as EolCatalogEntryInput[];
      if (!Array.isArray(entries) || entries.length === 0) {
        setEolError("El JSON debe ser un arreglo de entradas EOL o un objeto con clave entries.");
        setEolSaving(false);
        return;
      }
      const res = await hostGridApi.importEolCatalog({
        entries,
        reevaluate_fleet: eolReevaluate,
      });
      setEolImportResult(res);
      setEolJsonPayload("");
      await loadEolCatalog(eolFamilyFilter, 0);
    } catch (err) {
      setEolError(
        err instanceof ApiError
          ? err.detail
          : "JSON inválido o error importando catálogo EOL offline."
      );
    } finally {
      setEolSaving(false);
    }
  };

  const handleReevaluateEol = async () => {
    setEolSaving(true);
    setEolError(null);
    setEolReevalResult(null);
    try {
      const res = await hostGridApi.reevaluateFleetEol();
      setEolReevalResult(res);
    } catch (err) {
      setEolError(
        err instanceof ApiError ? err.detail : "Error re-evaluando estado EOL de la flota."
      );
    } finally {
      setEolSaving(false);
    }
  };

  const handleSearch = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    if (!query.trim()) return;
    searchAbortRef.current?.abort();
    const controller = new AbortController();
    searchAbortRef.current = controller;
    setLoading(true);
    setError(null);
    setResultOffset(0);
    try {
      const res = await hostGridApi.searchCves(query.trim(), controller.signal);
      setResult(res);
    } catch (err) {
      if (controller.signal.aborted) return;
      setError(err instanceof ApiError ? err.detail : "Error realizando búsqueda inversa.");
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  };

  const handleImportFeed = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    if (!feedPayload.trim()) return;
    setSyncing(true);
    setSyncError(null);
    setSyncResult(null);
    setNormalizedSyncCount(null);
    try {
      if (feedFormat === "normalized") {
        const parsed: unknown = JSON.parse(feedPayload);
        const advisories = (
          Array.isArray(parsed)
            ? parsed
            : (parsed as { advisories?: unknown }).advisories
        ) as CveAdvisoryIn[];
        if (!Array.isArray(advisories) || advisories.length === 0) {
          setSyncError("El JSON normalizado debe ser un arreglo de advisories o {\"advisories\":[...]}.");
          setSyncing(false);
          return;
        }
        const syncRes = await hostGridApi.syncCveAdvisories({ advisories });
        setNormalizedSyncCount(syncRes.upserted);
        if (rescanOnImport) {
          const resc = await hostGridApi.rescanFleetCves();
          setRescanResult(resc);
        }
      } else {
        const res = await hostGridApi.importCveFeed({
          feed_format: feedFormat,
          ecosystem: feedEcosystem.trim() || null,
          payload: feedPayload,
          rescan_fleet: rescanOnImport,
        });
        setSyncResult(res);
      }
      setFeedPayload("");
    } catch (err) {
      setSyncError(
        err instanceof ApiError ? err.detail : "Error importando feed CVE offline."
      );
    } finally {
      setSyncing(false);
    }
  };

  const refreshAsyncJob = useCallback(async (jobId: string) => {
    manualJobAbortRef.current?.abort();
    const controller = new AbortController();
    manualJobAbortRef.current = controller;
    try {
      const updated = await hostGridApi.getOpsJob(jobId, controller.signal);
      setAsyncJob(updated);
    } catch (err) {
      if (controller.signal.aborted) return;
      setSyncError(
        err instanceof ApiError ? err.detail : "Error consultando estado del trabajo en 2º plano."
      );
    }
  }, []);

  const asyncJobId = asyncJob?.id ?? null;
  const asyncJobStatus = asyncJob?.status ?? null;

  useEffect(() => {
    if (!asyncJobId || (asyncJobStatus !== "pending" && asyncJobStatus !== "running")) {
      return undefined;
    }
    let cancelled = false;
    let timerId: number | undefined;
    let activeController: AbortController | null = null;

    const poll = async () => {
      activeController = new AbortController();
      try {
        const updated = await hostGridApi.getOpsJob(asyncJobId, activeController.signal);
        if (cancelled) return;
        setAsyncJob(updated);
        if (updated.status === "pending" || updated.status === "running") {
          timerId = window.setTimeout(() => {
            void poll();
          }, 3000);
        }
      } catch (err) {
        if (cancelled || activeController.signal.aborted) return;
        setSyncError(
          err instanceof ApiError
            ? err.detail
            : "Error consultando estado del trabajo en 2º plano."
        );
      }
    };

    timerId = window.setTimeout(() => {
      void poll();
    }, 3000);

    return () => {
      cancelled = true;
      if (timerId !== undefined) window.clearTimeout(timerId);
      activeController?.abort();
    };
  }, [asyncJobId, asyncJobStatus]);

  const handleRescanFleetAsync = async () => {
    setSyncing(true);
    setSyncError(null);
    setRescanResult(null);
    try {
      const job = await hostGridApi.rescanFleetCvesAsync();
      setAsyncJob(job);
    } catch (err) {
      setSyncError(
        err instanceof ApiError ? err.detail : "Error encolando re-escaneo asíncrono de flota."
      );
    } finally {
      setSyncing(false);
    }
  };

  const handleRescanFleet = async () => {
    setSyncing(true);
    setSyncError(null);
    setRescanResult(null);
    try {
      const res = await hostGridApi.rescanFleetCves();
      setRescanResult(res);
    } catch (err) {
      setSyncError(
        err instanceof ApiError ? err.detail : "Error re-evaluando flota contra catálogo CVE."
      );
    } finally {
      setSyncing(false);
    }
  };

  const visibleSearchItems = result
    ? result.items.slice(resultOffset, resultOffset + PAGE_LIMIT)
    : [];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-slate-50">Búsqueda Inversa de CVEs y Paquetes</h1>
        <p className="text-xs text-slate-400">
          Localiza en segundos qué servidores de la flota están afectados por un CVE ID o ejecutan un paquete vulnerable
        </p>
      </div>

      <form onSubmit={(e) => void handleSearch(e)} className="flex flex-wrap gap-2">
        <label htmlFor="cve-query" className="sr-only">
          CVE ID o nombre de paquete
        </label>
        <input
          id="cve-query"
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Ej: CVE-2024-6387, openssh-server, openssl..."
          className="min-w-[260px] flex-1 rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder-slate-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        />
        <button
          type="submit"
          disabled={loading}
          className="inline-flex min-h-8 items-center gap-1.5 rounded-md bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300"
        >
          <Search className="h-4 w-4" aria-hidden="true" />
          <span>{loading ? "Buscando..." : "Buscar en flota"}</span>
        </button>
      </form>

      {isAdmin && (
        <details className="hg-disclosure rounded-md border border-slate-800 bg-[#0f172a] p-4">
          <summary className="text-sm font-semibold text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400">
            <Database className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <span>Sincronización Offline de Feeds CVE (OSV / Trivy / OVAL / Normalizado) — Admin</span>
          </summary>

          <div className="mt-4 space-y-4 border-t border-slate-800 pt-4">
            {syncError && (
              <div
                role="alert"
                className="rounded-md border border-red-800 bg-red-950 p-3 text-xs text-red-200"
              >
                {syncError}
              </div>
            )}

            {syncResult && (
              <div
                role="status"
                className="rounded-md border border-emerald-700 bg-emerald-950 p-3 text-xs text-emerald-100 tabular-nums"
              >
                Feed <strong className="font-mono uppercase">{syncResult.feed_format}</strong>{" "}
                importado: {syncResult.parsed} avisos analizados, {syncResult.upserted} guardados,{" "}
                {syncResult.hosts_rescanned} servidores re-evaluados ({syncResult.total_cve_matches}{" "}
                coincidencias activas).
              </div>
            )}

            {normalizedSyncCount !== null && (
              <div
                role="status"
                className="rounded-md border border-emerald-700 bg-emerald-950 p-3 text-xs text-emerald-100 tabular-nums"
              >
                Feed normalizado sincronizado vía <code className="font-mono">/sync-feed</code>:{" "}
                {normalizedSyncCount} avisos guardados.
              </div>
            )}

            {rescanResult && (
              <div
                role="status"
                className="rounded-md border border-sky-700 bg-sky-950 p-3 text-xs text-sky-100 tabular-nums"
              >
                Re-escaneo offline completado: {rescanResult.hosts_rescanned} servidores,{" "}
                {rescanResult.total_cve_matches} CVEs ({rescanResult.critical_matches} críticos /{" "}
                {rescanResult.high_matches} altos).
              </div>
            )}

            {asyncJob && (
              <div
                role="status"
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-indigo-700 bg-indigo-950 p-3 text-xs text-indigo-100 tabular-nums"
              >
                <span>
                  Trabajo asíncrono <code className="font-mono">{asyncJob.id.slice(0, 8)}</code> (
                  <strong className="uppercase">{asyncJob.status}</strong>):{" "}
                  {asyncJob.progress_current}/{asyncJob.progress_total} servidores
                  {asyncJob.error_detail ? ` — ${asyncJob.error_detail}` : ""}.
                </span>
                <button
                  type="button"
                  onClick={() => void refreshAsyncJob(asyncJob.id)}
                  className="inline-flex min-h-7 items-center gap-1 rounded border border-indigo-600 bg-indigo-900 px-2.5 py-1 text-[11px] font-medium text-indigo-100 hover:bg-indigo-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                >
                  <RefreshCw className="h-3 w-3" aria-hidden="true" />
                  <span>Refrescar estado</span>
                </button>
              </div>
            )}

            <form onSubmit={(e) => void handleImportFeed(e)} className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="cve-feed-format"
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    Formato del feed offline
                  </label>
                  <select
                    id="cve-feed-format"
                    value={feedFormat}
                    onChange={(e) => setFeedFormat(e.target.value as UiFeedFormat)}
                    className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                  >
                    <option value="osv">OSV JSON (vulns / array / objeto)</option>
                    <option value="trivy">Trivy JSON (Results / Vulnerabilities)</option>
                    <option value="oval">OVAL XML (definiciones distro)</option>
                    <option value="normalized">Normalizado JSON (/api/v1/cves/sync-feed)</option>
                  </select>
                </div>

                <div>
                  <label
                    htmlFor="cve-feed-eco"
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    Ecosistema por defecto (obligatorio para OVAL)
                  </label>
                  <input
                    id="cve-feed-eco"
                    type="text"
                    disabled={feedFormat === "normalized"}
                    value={feedEcosystem}
                    onChange={(e) => setFeedEcosystem(e.target.value)}
                    placeholder="Ej: Debian:12, Ubuntu:22.04, RedHat:9"
                    className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="cve-feed-payload"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Contenido exportado (JSON o XML)
                </label>
                <textarea
                  id="cve-feed-payload"
                  rows={5}
                  value={feedPayload}
                  onChange={(e) => setFeedPayload(e.target.value)}
                  placeholder='{"vulns":[...]} o reporte Trivy JSON / OVAL XML / [{"cve_id":"CVE-..."}]'
                  className="w-full rounded border border-slate-700 bg-slate-950 p-2.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3">
                <label className="inline-flex items-center gap-2 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={rescanOnImport}
                    onChange={(e) => setRescanOnImport(e.target.checked)}
                    className="rounded border-slate-600 bg-slate-950"
                  />
                  <span>Re-evaluar automáticamente los últimos snapshots de toda la flota</span>
                </label>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={syncing}
                    onClick={() => void handleRescanFleetAsync()}
                    className="inline-flex min-h-7 items-center gap-1.5 rounded-md border border-indigo-700 bg-indigo-950 px-3 py-1.5 text-xs font-medium text-indigo-200 hover:bg-indigo-900 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                  >
                    <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Re-escanear en 2º plano</span>
                  </button>
                  <button
                    type="button"
                    disabled={syncing}
                    onClick={() => void handleRescanFleet()}
                    className="inline-flex min-h-7 items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                  >
                    <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Re-escanear Flota</span>
                  </button>
                  <button
                    type="submit"
                    disabled={!feedPayload.trim() || syncing}
                    className="inline-flex min-h-7 items-center gap-1.5 rounded-md bg-sky-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300"
                  >
                    <span>{syncing ? "Procesando..." : "Importar Feed Offline"}</span>
                  </button>
                </div>
              </div>
            </form>
          </div>
        </details>
      )}

      <details
        className="hg-disclosure rounded-md border border-slate-800 bg-[#0f172a] p-4"
        onToggle={(e) => {
          if (e.currentTarget.open && !eolLoaded && !eolLoading) {
            void loadEolCatalog(eolFamilyFilter, 0);
          }
        }}
      >
        <summary className="text-sm font-semibold text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400">
          <CalendarClock className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <span>Catálogo EOL Offline de Distribuciones Linux</span>
        </summary>

        <div className="mt-4 space-y-4 border-t border-slate-800 pt-4">
          {eolError && (
            <div
              role="alert"
              className="rounded-md border border-red-800 bg-red-950 p-3 text-xs text-red-200"
            >
              {eolError}
            </div>
          )}

          {eolImportResult && (
            <div
              role="status"
              className="rounded-md border border-emerald-700 bg-emerald-950 p-3 text-xs text-emerald-100 tabular-nums"
            >
              Catálogo EOL actualizado: {eolImportResult.upserted} entradas guardadas,{" "}
              {eolImportResult.hosts_reevaluated} servidores re-evaluados ({eolImportResult.eol_hosts_count}{" "}
              EOL / {eolImportResult.approaching_eol_count} próximos a EOL).
            </div>
          )}

          {eolReevalResult && (
            <div
              role="status"
              className="rounded-md border border-sky-700 bg-sky-950 p-3 text-xs text-sky-100 tabular-nums"
            >
              Re-evaluación EOL completada: {eolReevalResult.hosts_reevaluated} servidores,{" "}
              {eolReevalResult.eol_hosts_count} en EOL / {eolReevalResult.approaching_eol_count}{" "}
              próximos a EOL.
            </div>
          )}

          <div className="flex flex-wrap items-end justify-between gap-3">
            <div>
              <label
                htmlFor="eol-family-filter"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                Filtrar por familia de sistema operativo
              </label>
              <select
                id="eol-family-filter"
                value={eolFamilyFilter}
                onChange={(e) => {
                  const val = e.target.value;
                  setEolFamilyFilter(val);
                  void loadEolCatalog(val, 0);
                }}
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              >
                <option value="">Todas las distribuciones</option>
                <option value="debian">Debian</option>
                <option value="ubuntu">Ubuntu</option>
                <option value="rhel">RHEL</option>
                <option value="centos">CentOS</option>
                <option value="alpine">Alpine</option>
                <option value="suse">SUSE</option>
                <option value="other">Otro / UNIX</option>
              </select>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={eolLoading}
                onClick={() => void loadEolCatalog(eolFamilyFilter, eolOffset)}
                className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Actualizar catálogo EOL</span>
              </button>
              {isAdmin && (
                <button
                  type="button"
                  disabled={eolSaving}
                  onClick={() => void handleReevaluateEol()}
                  className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                >
                  <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Re-evaluar EOL de Flota</span>
                </button>
              )}
            </div>
          </div>

          <div
            tabIndex={0}
            role="region"
            aria-labelledby="eol-catalog-caption"
            className="hg-table-wrapper hg-scroller rounded-md border border-slate-800 bg-[#0b1120]"
          >
            <table className="hg-data-table text-left text-xs">
              <caption id="eol-catalog-caption" className="sr-only">
                Catálogo offline de fechas End-of-Life de distribuciones Linux
              </caption>
              <thead>
                <tr className="border-b border-slate-700 text-[11px] uppercase text-slate-300">
                  <th scope="col" className="px-3 py-2">Distribución / Versión</th>
                  <th scope="col" className="px-3 py-2">Codename</th>
                  <th scope="col" className="px-3 py-2">EOL Estándar</th>
                  <th scope="col" className="px-3 py-2">EOL Extendido</th>
                  <th scope="col" className="px-3 py-2">Estado</th>
                  <th scope="col" className="px-3 py-2">Notas</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {eolLoading ? (
                  <tr>
                    <td colSpan={6} className="px-3 py-4 text-center text-slate-400">
                      Cargando catálogo EOL...
                    </td>
                  </tr>
                ) : eolItems.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-3 py-4 text-center text-slate-400">
                      Sin registros EOL para el filtro seleccionado.
                    </td>
                  </tr>
                ) : (
                  eolItems.map((item) => (
                    <tr key={item.id} className="hover:bg-slate-900/70">
                      <th scope="row" className="px-3 py-2 font-mono text-sky-300">
                        {item.os_family} {item.os_version}
                      </th>
                      <td data-label="Codename" className="px-3 py-2 font-mono text-slate-300">
                        {item.codename ?? "—"}
                      </td>
                      <td data-label="EOL Estándar" className="px-3 py-2 font-mono tabular-nums text-slate-100">
                        {item.standard_eol_date}
                      </td>
                      <td data-label="EOL Extendido" className="px-3 py-2 font-mono tabular-nums text-slate-300">
                        {item.extended_eol_date ?? "—"}
                      </td>
                      <td data-label="Estado" className="px-3 py-2">
                        <EolBadge status={item.computed_status} />
                      </td>
                      <td data-label="Notas" className="px-3 py-2 text-slate-400">
                        {item.notes ?? "—"}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <PaginationBar
            label="catálogo EOL"
            total={eolTotal}
            limit={PAGE_LIMIT}
            offset={eolOffset}
            disabled={eolLoading}
            onPageChange={(next) => void loadEolCatalog(eolFamilyFilter, next)}
          />

          {isAdmin && (
            <form onSubmit={(e) => void handleEolImport(e)} className="space-y-3 border-t border-slate-800 pt-3">
              <div>
                <label
                  htmlFor="eol-import-payload"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Importar / actualizar catálogo EOL offline (JSON)
                </label>
                <textarea
                  id="eol-import-payload"
                  rows={4}
                  value={eolJsonPayload}
                  onChange={(e) => setEolJsonPayload(e.target.value)}
                  placeholder='[{"os_family":"debian","os_version":"12","codename":"bookworm","standard_eol_date":"2026-06-10","notes":"LTS"}]'
                  className="w-full rounded border border-slate-700 bg-slate-950 p-2.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3">
                <label className="inline-flex items-center gap-2 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={eolReevaluate}
                    onChange={(e) => setEolReevaluate(e.target.checked)}
                    className="rounded border-slate-600 bg-slate-950"
                  />
                  <span>Re-evaluar automáticamente el estado EOL de toda la flota</span>
                </label>

                <button
                  type="submit"
                  disabled={!eolJsonPayload.trim() || eolSaving}
                  className="inline-flex min-h-7 items-center gap-1.5 rounded-md bg-sky-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300"
                >
                  <span>{eolSaving ? "Importando..." : "Importar Catálogo EOL"}</span>
                </button>
              </div>
            </form>
          )}
        </div>
      </details>

      {error && (
        <div role="alert" className="rounded-md border border-red-800 bg-red-950 p-3 text-sm text-red-200">
          {error}
        </div>
      )}

      {result && (
        <div className="space-y-2">
          <p aria-live="polite" className="text-xs text-slate-300 tabular-nums">
            Resultados para <strong className="font-mono text-sky-300">{result.query}</strong>:{" "}
            <strong>{result.total}</strong> coincidencias
          </p>

          <div
            tabIndex={0}
            role="region"
            aria-labelledby="cve-search-caption"
            className="hg-table-wrapper hg-scroller rounded-md border border-slate-800 bg-[#0f172a]"
          >
            <table className="hg-data-table text-left text-xs">
              <caption id="cve-search-caption" className="sr-only">
                Resultados de búsqueda inversa de CVEs y paquetes
              </caption>
              <thead>
                <tr className="border-b border-slate-700 text-[11px] uppercase text-slate-300">
                  <th scope="col" className="px-3 py-2.5">Servidor</th>
                  <th scope="col" className="px-3 py-2.5">SO / EOL</th>
                  <th scope="col" className="px-3 py-2.5">CVE / Severidad</th>
                  <th scope="col" className="px-3 py-2.5">Paquete &amp; Versión</th>
                  <th scope="col" className="px-3 py-2.5">Versión corregida</th>
                  <th scope="col" className="px-3 py-2.5">Exposición de red</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {visibleSearchItems.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-3 py-6 text-center text-slate-400">
                      Ningún servidor afectado para la consulta indicada.
                    </td>
                  </tr>
                ) : (
                  visibleSearchItems.map((item, idx) => (
                    <tr key={`${item.host_id}-${item.package_name}-${item.cve_id ?? idx}`} className="hover:bg-slate-900/70">
                      <th scope="row" className="px-3 py-2.5 font-mono text-sky-300">
                        <Link to={`/hosts/${item.host_id}`} className="hover:underline">
                          {item.hostname}
                        </Link>
                      </th>
                      <td data-label="SO / EOL" className="px-3 py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span>{item.os}</span>
                          <EolBadge status={item.eol_status} />
                        </div>
                      </td>
                      <td data-label="CVE / Severidad" className="px-3 py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono font-semibold text-slate-100">
                            {item.cve_id ?? "Inventario"}
                          </span>
                          <SeverityBadge severity={item.effective_severity} />
                        </div>
                      </td>
                      <td data-label="Paquete & Versión" className="px-3 py-2.5 font-mono">
                        <span className="text-slate-100">{item.package_name}</span>{" "}
                        <span className="text-slate-400">{item.installed_version}</span>
                      </td>
                      <td data-label="Versión corregida" className="px-3 py-2.5 font-mono text-emerald-300">
                        {item.fixed_version ?? "Sin parche / EOL"}
                      </td>
                      <td data-label="Exposición de red" className="px-3 py-2.5 font-mono">
                        {item.exposed_network ? (
                          <span className="rounded border border-red-700 bg-red-950 px-1.5 py-0.5 text-red-200">
                            ▲ {item.exposed_ports.join(", ") || "Expuesto"}
                          </span>
                        ) : (
                          <span className="text-slate-400">Interno / No expuesto</span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <PaginationBar
            label="resultados CVE"
            total={result.items.length}
            limit={PAGE_LIMIT}
            offset={resultOffset}
            onPageChange={setResultOffset}
          />
        </div>
      )}
    </div>
  );
}
