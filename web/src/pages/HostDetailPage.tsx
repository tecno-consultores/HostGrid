// SPDX-License-Identifier: GPL-3.0-only

import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import { ApiError, hostGridApi } from "../api/client";
import { CapabilityBadge } from "../components/Badges";
import { PaginationBar } from "../components/PaginationBar";
import { ScoreTrendChart } from "../components/ScoreTrendChart";
import { useAuth } from "../context/AuthContext";
import type { HostDetailResponse, SnapshotSummary } from "../types/api";
import { closeModalDialog, openModalDialog, triggerFileDownload } from "../utils/dialog";
import { DriftTab } from "./host-detail/DriftTab";
import { FindingsTab } from "./host-detail/FindingsTab";
import { HostHeaderCard } from "./host-detail/HostHeaderCard";
import { PackagesTab } from "./host-detail/PackagesTab";
import { RevokeCredentialDialog } from "./host-detail/RevokeCredentialDialog";

type DetailTab = "overview" | "findings" | "drift" | "packages";
const TAB_ORDER: readonly { id: DetailTab; label: string }[] = [
  { id: "overview", label: "Capacidades & Evolución" },
  { id: "findings", label: "Hallazgos Deduplicados" },
  { id: "drift", label: "Drift entre Snapshots" },
  { id: "packages", label: "Paquetes SBOM" },
];
const SNAPSHOT_PAGE_LIMIT = 50;

export function HostDetailPage() {
  const { user } = useAuth();
  const canOperate = user?.role === "operator" || user?.role === "admin";
  const { hostId = "" } = useParams();
  const [host, setHost] = useState<HostDetailResponse | null>(null);
  const [snapshots, setSnapshots] = useState<readonly SnapshotSummary[]>([]);
  const [snapshotsTotal, setSnapshotsTotal] = useState(0);
  const [snapshotsOffset, setSnapshotsOffset] = useState(0);
  const [snapshotsLoading, setSnapshotsLoading] = useState(false);
  const [selectedSnapshotId, setSelectedSnapshotId] = useState<string>("");
  const [activeTab, setActiveTab] = useState<DetailTab>("overview");
  const [visitedTabs, setVisitedTabs] = useState<ReadonlySet<DetailTab>>(
    () => new Set<DetailTab>(["overview"])
  );
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [tabRefreshNonce, setTabRefreshNonce] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const tabRefs = useRef<Partial<Record<DetailTab, HTMLButtonElement | null>>>({});
  const snapshotsAbortRef = useRef<AbortController | null>(null);
  const prevHostIdRef = useRef<string>(hostId);

  const revokeDialogRef = useRef<HTMLDialogElement | null>(null);
  const [revokeRationale, setRevokeRationale] = useState("Credencial comprometida o nodo retirado");
  const [revoking, setRevoking] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);
  const [revokeNotice, setRevokeNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!hostId) return undefined;
    const hostChanged = prevHostIdRef.current !== hostId;
    prevHostIdRef.current = hostId;
    snapshotsAbortRef.current?.abort();
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    if (hostChanged) {
      setSelectedSnapshotId("");
      setSnapshots([]);
      setSnapshotsTotal(0);
      setSnapshotsOffset(0);
      setVisitedTabs(new Set<DetailTab>(["overview"]));
      setExportError(null);
      setRevokeNotice(null);
    } else {
      setSnapshotsOffset(0);
    }
    Promise.all([
      hostGridApi.getHost(hostId, controller.signal),
      hostGridApi.listHostSnapshots(hostId, SNAPSHOT_PAGE_LIMIT, 0, controller.signal),
    ])
      .then(([hostRes, snapRes]) => {
        setHost(hostRes);
        setSnapshots(snapRes.items ?? []);
        setSnapshotsTotal(snapRes.total ?? (snapRes.items ?? []).length);
        const initialSnap = hostRes?.latest_snapshot_id ?? snapRes.items?.[0]?.id ?? "";
        setSelectedSnapshotId(initialSnap);
        setTabRefreshNonce(refreshNonce);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setError(err instanceof ApiError ? err.detail : "Error cargando detalle del servidor.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => {
      controller.abort();
      snapshotsAbortRef.current?.abort();
    };
  }, [hostId, refreshNonce]);

  const handleSnapshotsPage = async (nextOffset: number) => {
    if (!hostId) return;
    snapshotsAbortRef.current?.abort();
    const controller = new AbortController();
    snapshotsAbortRef.current = controller;
    setSnapshotsLoading(true);
    setExportError(null);
    try {
      const snapRes = await hostGridApi.listHostSnapshots(
        hostId,
        SNAPSHOT_PAGE_LIMIT,
        nextOffset,
        controller.signal
      );
      const nextItems = snapRes.items ?? [];
      setSnapshots(nextItems);
      setSnapshotsTotal(snapRes.total ?? nextItems.length);
      setSnapshotsOffset(nextOffset);
      if (nextItems.length > 0) {
        setSelectedSnapshotId((prev) =>
          nextItems.some((s) => s.id === prev) ? prev : nextItems[0]!.id
        );
      }
    } catch (err) {
      if (controller.signal.aborted) return;
      setExportError(err instanceof ApiError ? err.detail : "Error paginando snapshots.");
    } finally {
      if (!controller.signal.aborted) setSnapshotsLoading(false);
    }
  };

  const activateTab = (nextId: DetailTab, focusTab: boolean) => {
    setActiveTab(nextId);
    setVisitedTabs((prev) => {
      if (prev.has(nextId)) return prev;
      const next = new Set(prev);
      next.add(nextId);
      return next;
    });
    const btn = tabRefs.current[nextId];
    if (btn) {
      if (focusTab) btn.focus();
      if (typeof btn.scrollIntoView === "function") {
        btn.scrollIntoView({ block: "nearest", inline: "nearest" });
      }
    }
  };

  const handleTabKeyDown = (evt: KeyboardEvent<HTMLDivElement>) => {
    const idx = TAB_ORDER.findIndex((t) => t.id === activeTab);
    if (evt.key === "ArrowRight") {
      evt.preventDefault();
      const next = TAB_ORDER[(idx + 1) % TAB_ORDER.length];
      if (next) activateTab(next.id, true);
    } else if (evt.key === "ArrowLeft") {
      evt.preventDefault();
      const prev = TAB_ORDER[(idx - 1 + TAB_ORDER.length) % TAB_ORDER.length];
      if (prev) activateTab(prev.id, true);
    } else if (evt.key === "Home") {
      evt.preventDefault();
      const first = TAB_ORDER[0];
      if (first) activateTab(first.id, true);
    } else if (evt.key === "End") {
      evt.preventDefault();
      const last = TAB_ORDER[TAB_ORDER.length - 1];
      if (last) activateTab(last.id, true);
    }
  };

  const handleDownloadStructuredReport = async (format: "json" | "sarif") => {
    if (!host) return;
    setExportError(null);
    try {
      const data = await hostGridApi.exportHostReport(host.id, format);
      const mime = format === "sarif" ? "application/sarif+json" : "application/json";
      const ext = format === "sarif" ? "sarif.json" : "json";
      triggerFileDownload(JSON.stringify(data, null, 2), mime, `hostgrid-${host.hostname}.${ext}`);
    } catch (err) {
      setExportError(
        err instanceof ApiError ? err.detail : `Error exportando reporte ${format.toUpperCase()}.`
      );
    }
  };

  const handleDownloadTextReport = async (format: "markdown" | "html") => {
    if (!host) return;
    setExportError(null);
    try {
      const content = await hostGridApi.exportHostTextReport(host.id, format);
      const mime = format === "markdown" ? "text/markdown;charset=utf-8" : "text/html;charset=utf-8";
      const ext = format === "markdown" ? "md" : "html";
      triggerFileDownload(content, mime, `hostgrid-${host.hostname}.${ext}`);
    } catch (err) {
      setExportError(
        err instanceof ApiError ? err.detail : `Error exportando reporte ${format.toUpperCase()}.`
      );
    }
  };

  const openRevokeDialog = () => {
    setRevokeError(null);
    setRevokeRationale("Credencial comprometida o nodo retirado");
    openModalDialog(revokeDialogRef.current);
  };

  const closeRevokeDialog = () => {
    setRevokeError(null);
    setRevokeRationale("Credencial comprometida o nodo retirado");
    closeModalDialog(revokeDialogRef.current);
  };

  const handleConfirmRevoke = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    if (!host) return;
    setRevokeError(null);
    if (revokeRationale.trim().length < 3) {
      setRevokeError("Ingresa una justificación auditable de al menos 3 caracteres.");
      return;
    }
    setRevoking(true);
    try {
      await hostGridApi.revokeHostCredential(host.id, revokeRationale.trim());
      setHost({ ...host, has_active_credential: false });
      setRevokeNotice(`Credencial del agente en ${host.hostname} revocada.`);
      closeModalDialog(revokeDialogRef.current);
    } catch (err) {
      setRevokeError(err instanceof ApiError ? err.detail : "Error revocando credencial.");
    } finally {
      setRevoking(false);
    }
  };

  if (loading) {
    return <p className="py-8 text-sm text-slate-400">Cargando detalle del servidor...</p>;
  }
  if (error || !host) {
    return (
      <div className="space-y-3">
        <Link to="/" className="inline-flex items-center gap-1 text-xs text-sky-300 hover:underline">
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          Volver a la flota
        </Link>
        <div role="alert" className="rounded-md border border-red-800 bg-red-950 p-3 text-sm text-red-200">
          {error ?? "Servidor no encontrado."}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <HostHeaderCard
        host={host}
        snapshots={snapshots}
        selectedSnapshotId={selectedSnapshotId}
        canOperate={canOperate}
        refreshing={loading}
        onRefresh={() => setRefreshNonce((n) => n + 1)}
        onSelectSnapshot={setSelectedSnapshotId}
        onDownloadJson={() => void handleDownloadStructuredReport("json")}
        onDownloadSarif={() => void handleDownloadStructuredReport("sarif")}
        onDownloadMarkdown={() => void handleDownloadTextReport("markdown")}
        onDownloadHtml={() => void handleDownloadTextReport("html")}
        onOpenRevoke={openRevokeDialog}
      />

      {revokeNotice && (
        <div role="status" className="rounded-md border border-emerald-800 bg-emerald-950 p-3 text-xs text-emerald-200">
          {revokeNotice}
        </div>
      )}

      {exportError && (
        <div role="alert" className="rounded-md border border-red-800 bg-red-950 p-3 text-xs text-red-200">
          {exportError}
        </div>
      )}

      <RevokeCredentialDialog
        dialogRef={revokeDialogRef}
        hostname={host.hostname}
        rationale={revokeRationale}
        revoking={revoking}
        error={revokeError}
        onChangeRationale={setRevokeRationale}
        onClose={closeRevokeDialog}
        onSubmit={(e) => void handleConfirmRevoke(e)}
      />

      <div>
        <div
          role="tablist"
          aria-label="Secciones de detalle del servidor"
          className="hg-tablist"
          onKeyDown={handleTabKeyDown}
        >
          {TAB_ORDER.map((tab) => {
            const isSelected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                ref={(el) => {
                  tabRefs.current[tab.id] = el;
                }}
                type="button"
                role="tab"
                id={`tab-${tab.id}`}
                aria-controls={`panel-${tab.id}`}
                tabIndex={isSelected ? 0 : -1}
                aria-selected={isSelected}
                onClick={() => activateTab(tab.id, false)}
                className="hg-tab focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        <div
          id="panel-overview"
          role="tabpanel"
          aria-labelledby="tab-overview"
          hidden={activeTab !== "overview"}
          tabIndex={activeTab === "overview" ? 0 : undefined}
        >
          <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
            <section className="rounded-md border border-slate-800 bg-[#0f172a] p-4">
              <h2 className="mb-3 text-sm font-semibold text-slate-100">
                Capability Probe (Degradación Controlada)
              </h2>
              {Object.keys(host.capabilities).length === 0 ? (
                <p className="text-xs text-slate-400">Sin metadatos de capacidades detectadas.</p>
              ) : (
                <ul role="list" className="space-y-2">
                  {Object.entries(host.capabilities).map(([name, cap]) => (
                    <li
                      key={name}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-slate-950 px-3 py-2 text-xs"
                    >
                      <div>
                        <span className="font-mono font-medium text-slate-100">{name}</span>
                        {cap.reason && (
                          <p className="text-[11px] text-slate-400">Motivo: {cap.reason}</p>
                        )}
                      </div>
                      <CapabilityBadge cap={cap} />
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="rounded-md border border-slate-800 bg-[#0f172a] p-4">
              <h2 className="mb-3 text-sm font-semibold text-slate-100">
                Evolución Histórica del Puntaje Lynis
              </h2>
              <ScoreTrendChart snapshots={snapshots} />
              {snapshotsTotal > SNAPSHOT_PAGE_LIMIT && (
                <PaginationBar
                  label="snapshots"
                  total={snapshotsTotal}
                  limit={SNAPSHOT_PAGE_LIMIT}
                  offset={snapshotsOffset}
                  disabled={snapshotsLoading}
                  onPageChange={(next) => void handleSnapshotsPage(next)}
                />
              )}
            </section>
          </div>
        </div>

        <div
          id="panel-findings"
          role="tabpanel"
          aria-labelledby="tab-findings"
          hidden={activeTab !== "findings"}
          tabIndex={activeTab === "findings" ? 0 : undefined}
        >
          {(activeTab === "findings" || visitedTabs.has("findings")) && (
            <FindingsTab snapshotId={selectedSnapshotId} refreshNonce={tabRefreshNonce} />
          )}
        </div>

        <div
          id="panel-drift"
          role="tabpanel"
          aria-labelledby="tab-drift"
          hidden={activeTab !== "drift"}
          tabIndex={activeTab === "drift" ? 0 : undefined}
        >
          {(activeTab === "drift" || visitedTabs.has("drift")) && (
            <DriftTab snapshotId={selectedSnapshotId} refreshNonce={tabRefreshNonce} />
          )}
        </div>

        <div
          id="panel-packages"
          role="tabpanel"
          aria-labelledby="tab-packages"
          hidden={activeTab !== "packages"}
          tabIndex={activeTab === "packages" ? 0 : undefined}
        >
          {(activeTab === "packages" || visitedTabs.has("packages")) && (
            <PackagesTab
              hostId={host.id}
              hostname={host.hostname}
              latestSnapshotAt={host.latest_snapshot_at}
              refreshNonce={tabRefreshNonce}
            />
          )}
        </div>
      </div>
    </div>
  );
}
