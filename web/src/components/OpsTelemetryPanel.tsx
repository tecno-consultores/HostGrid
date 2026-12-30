// SPDX-License-Identifier: GPL-3.0-only

import { useCallback, useEffect, useRef, useState } from "react";
import { Activity, Bell, RefreshCw } from "lucide-react";
import { ApiError, hostGridApi } from "../api/client";
import type { AlertDeliveryItem, AlertWebhookItem, BackgroundJobItem } from "../types/api";
import { parsePrometheusMetrics, type ParsedOpsMetrics } from "../utils/prometheus";
import { PaginationBar } from "./PaginationBar";

interface OpsTelemetryPanelProps {
  readonly webhooks: readonly AlertWebhookItem[];
  readonly refreshToken?: number;
  readonly showDeliveries?: boolean;
}

const DELIVERY_PAGE_LIMIT = 25;

const DELIVERY_STATUS_STYLE: Readonly<
  Record<string, { readonly symbol: string; readonly label: string; readonly cls: string }>
> = {
  delivered: {
    symbol: "✓",
    label: "Entregado",
    cls: "border-emerald-700 bg-emerald-950 text-emerald-200",
  },
  failed: {
    symbol: "✕",
    label: "Fallido",
    cls: "border-red-700 bg-red-950 text-red-200",
  },
  skipped_ssrf: {
    symbol: "▲",
    label: "Bloqueado SSRF",
    cls: "border-amber-700 bg-amber-950 text-amber-200",
  },
  retrying: {
    symbol: "↻",
    label: "Reintentando",
    cls: "border-amber-700 bg-amber-950 text-amber-200",
  },
  dead_letter: {
    symbol: "✕",
    label: "Dead Letter",
    cls: "border-red-700 bg-red-950 text-red-200",
  },
};

function DeliveryStatusBadge({ status }: { readonly status: string }) {
  const cfg = DELIVERY_STATUS_STYLE[status] ?? {
    symbol: "○",
    label: status,
    cls: "border-slate-600 bg-slate-800 text-slate-200",
  };
  return (
    <span
      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-semibold ${cfg.cls}`}
    >
      <span aria-hidden="true">{cfg.symbol}</span>
      <span>{cfg.label}</span>
    </span>
  );
}

function formatMetricValue(value: number | null): string {
  return value === null ? "—" : String(value);
}

function MetricCard({
  label,
  value,
  accent,
}: {
  readonly label: string;
  readonly value: string;
  readonly accent?: "default" | "danger" | "warning" | "ok";
}) {
  const valueClass =
    accent === "danger"
      ? "text-red-300"
      : accent === "warning"
        ? "text-amber-300"
        : accent === "ok"
          ? "text-emerald-300"
          : "text-slate-50";
  return (
    <div className="rounded border border-slate-800 bg-slate-950 px-3 py-2">
      <div className="text-[11px] text-slate-300">{label}</div>
      <div className={`mt-0.5 font-mono text-base font-semibold tabular-nums ${valueClass}`}>
        {value}
      </div>
    </div>
  );
}

export function OpsTelemetryPanel({
  webhooks,
  refreshToken = 0,
  showDeliveries = true,
}: OpsTelemetryPanelProps) {
  const [rawMetrics, setRawMetrics] = useState<string>("");
  const [parsedMetrics, setParsedMetrics] = useState<ParsedOpsMetrics | null>(null);
  const [metricsLoading, setMetricsLoading] = useState(false);
  const [metricsError, setMetricsError] = useState<string | null>(null);

  const [deliveries, setDeliveries] = useState<readonly AlertDeliveryItem[]>([]);
  const [deliveriesTotal, setDeliveriesTotal] = useState(0);
  const [deliveriesOffset, setDeliveriesOffset] = useState(0);
  const [deliveriesLoading, setDeliveriesLoading] = useState(false);
  const [deliveriesError, setDeliveriesError] = useState<string | null>(null);
  const [jobs, setJobs] = useState<readonly BackgroundJobItem[]>([]);
  const [jobsTotal, setJobsTotal] = useState(0);
  const [jobsLoading, setJobsLoading] = useState(false);
  const [jobsError, setJobsError] = useState<string | null>(null);
  const [statusAnnouncement, setStatusAnnouncement] = useState("");

  const metricsAbortRef = useRef<AbortController | null>(null);
  const deliveriesAbortRef = useRef<AbortController | null>(null);
  const jobsAbortRef = useRef<AbortController | null>(null);

  const loadMetrics = useCallback(async () => {
    metricsAbortRef.current?.abort();
    const controller = new AbortController();
    metricsAbortRef.current = controller;
    setMetricsLoading(true);
    setMetricsError(null);
    try {
      const text = await hostGridApi.getOpsMetrics(controller.signal);
      const parsed = parsePrometheusMetrics(text);
      if (parsed.seriesCount > 0 || text.includes("# TYPE")) {
        setRawMetrics(text);
        setParsedMetrics(parsed);
      } else {
        setRawMetrics("");
        setParsedMetrics(null);
      }
    } catch (err) {
      if (controller.signal.aborted) return;
      setMetricsError(
        err instanceof ApiError ? err.detail : "Error consultando métricas operativas."
      );
    } finally {
      if (!controller.signal.aborted) {
        setMetricsLoading(false);
      }
    }
  }, []);

  const loadDeliveries = useCallback(
    async (offset: number) => {
      if (!showDeliveries) return;
      deliveriesAbortRef.current?.abort();
      const controller = new AbortController();
      deliveriesAbortRef.current = controller;
      setDeliveriesLoading(true);
      setDeliveriesError(null);
      try {
        const res = await hostGridApi.listAlertDeliveries(
          DELIVERY_PAGE_LIMIT,
          offset,
          controller.signal
        );
        if (res && Array.isArray(res.items)) {
          setDeliveries(res.items);
          setDeliveriesTotal(typeof res.total === "number" ? res.total : res.items.length);
        }
      } catch (err) {
        if (controller.signal.aborted) return;
        setDeliveriesError(
          err instanceof ApiError ? err.detail : "Error consultando entregas de webhooks."
        );
      } finally {
        if (!controller.signal.aborted) {
          setDeliveriesLoading(false);
        }
      }
    },
    [showDeliveries]
  );

  const loadJobs = useCallback(async () => {
    if (!showDeliveries) return;
    jobsAbortRef.current?.abort();
    const controller = new AbortController();
    jobsAbortRef.current = controller;
    setJobsLoading(true);
    setJobsError(null);
    try {
      const res = await hostGridApi.listOpsJobs(10, 0, controller.signal);
      if (
        res &&
        Array.isArray(res.items) &&
        res.items.every((j) => typeof j.job_type === "string")
      ) {
        setJobs(res.items);
        setJobsTotal(typeof res.total === "number" ? res.total : res.items.length);
      }
    } catch (err) {
      if (controller.signal.aborted) return;
      setJobsError(
        err instanceof ApiError
          ? err.detail
          : "Error consultando cola de trabajos asíncronos."
      );
    } finally {
      if (!controller.signal.aborted) {
        setJobsLoading(false);
      }
    }
  }, [showDeliveries]);

  useEffect(() => {
    void loadMetrics();
    return () => {
      metricsAbortRef.current?.abort();
    };
  }, [loadMetrics, refreshToken]);

  useEffect(() => {
    if (!showDeliveries) return undefined;
    void loadDeliveries(deliveriesOffset);
    return () => {
      deliveriesAbortRef.current?.abort();
    };
  }, [loadDeliveries, deliveriesOffset, refreshToken, showDeliveries]);

  useEffect(() => {
    if (!showDeliveries) return undefined;
    void loadJobs();
    return () => {
      jobsAbortRef.current?.abort();
    };
  }, [loadJobs, refreshToken, showDeliveries]);

  const handleManualRefresh = async () => {
    const tasks: Promise<unknown>[] = [loadMetrics()];
    if (showDeliveries) {
      tasks.push(loadDeliveries(deliveriesOffset), loadJobs());
    }
    await Promise.allSettled(tasks);
    setStatusAnnouncement("Telemetría operativa actualizada.");
  };

  const isRefreshing = metricsLoading || deliveriesLoading || jobsLoading;
  const webhookNameById = new Map(webhooks.map((w) => [w.id, w.name]));

  return (
    <section
      aria-labelledby="ops-observability-heading"
      className="space-y-5 rounded-md border border-slate-800 bg-[#0f172a] p-4"
    >
      <div aria-live="polite" className="sr-only">
        {statusAnnouncement}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Activity className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <h2 id="ops-observability-heading" className="text-sm font-semibold text-slate-100">
            Observabilidad Prometheus y Entregas de Alertas
          </h2>
        </div>
        <button
          type="button"
          disabled={isRefreshing}
          onClick={() => void handleManualRefresh()}
          className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{isRefreshing ? "Actualizando..." : "Refrescar telemetría"}</span>
        </button>
      </div>

      <div className="space-y-3 rounded border border-slate-800 bg-slate-950 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold text-slate-100">
            Métricas del Control Plane (<code className="font-mono">/api/v1/ops/metrics</code>)
          </h3>
          {parsedMetrics && (
            <span className="font-mono text-[11px] text-slate-300 tabular-nums">
              {parsedMetrics.seriesCount} series activas
            </span>
          )}
        </div>

        {metricsError && (
          <div role="alert" className="rounded border border-red-800 bg-red-950 p-2 text-xs text-red-200">
            {metricsError}
          </div>
        )}

        {parsedMetrics ? (
          <>
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 lg:grid-cols-7">
              <MetricCard label="Hosts totales" value={formatMetricValue(parsedMetrics.hostsTotal)} />
              <MetricCard
                label="Hosts EOL"
                value={formatMetricValue(parsedMetrics.hostsEolTotal)}
                accent={(parsedMetrics.hostsEolTotal ?? 0) > 0 ? "danger" : "ok"}
              />
              <MetricCard
                label="Con CVE críticos"
                value={formatMetricValue(parsedMetrics.hostsCriticalCvesTotal)}
                accent={(parsedMetrics.hostsCriticalCvesTotal ?? 0) > 0 ? "danger" : "ok"}
              />
              <MetricCard
                label="Planes pendientes"
                value={formatMetricValue(parsedMetrics.patchPlansPendingTotal)}
                accent={(parsedMetrics.patchPlansPendingTotal ?? 0) > 0 ? "warning" : "default"}
              />
              <MetricCard
                label="Registros WORM"
                value={formatMetricValue(parsedMetrics.auditLogsTotal)}
              />
              <MetricCard
                label="Bloqueos 429"
                value={formatMetricValue(parsedMetrics.authRateLimitedTotal)}
                accent={(parsedMetrics.authRateLimitedTotal ?? 0) > 0 ? "warning" : "default"}
              />
              <MetricCard
                label="Peticiones HTTP"
                value={`${parsedMetrics.httpRequestsTotal} (${parsedMetrics.httpServerErrorsTotal} 5xx)`}
                accent={parsedMetrics.httpServerErrorsTotal > 0 ? "danger" : "default"}
              />
            </div>

            <details className="hg-disclosure rounded border border-slate-800 bg-slate-950 p-2.5 text-xs">
              <summary className="font-medium text-sky-300 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400">
                Ver exposición Prometheus 0.0.4 en texto plano
              </summary>
              <pre
                tabIndex={0}
                className="hg-scroller mt-2 max-h-56 overflow-auto rounded border border-slate-800 bg-[#090e1a] p-2.5 font-mono text-[11px] leading-relaxed text-slate-200"
              >
                {rawMetrics}
              </pre>
            </details>
          </>
        ) : (
          !metricsError && (
            <p className="text-xs text-slate-400">
              {metricsLoading
                ? "Cargando métricas Prometheus..."
                : "Aún no hay series Prometheus disponibles."}
            </p>
          )
        )}
      </div>

      {showDeliveries && (
        <div className="space-y-3 rounded border border-slate-800 bg-slate-950 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Bell className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              <h3 className="text-xs font-semibold text-slate-100">
                Historial de Entregas de Webhooks (<code className="font-mono">/api/v1/alerts/deliveries</code>)
              </h3>
            </div>
            <span className="font-mono text-[11px] text-slate-300 tabular-nums">
              Total: {deliveriesTotal}
            </span>
          </div>

          {deliveriesError && (
            <div role="alert" className="rounded border border-red-800 bg-red-950 p-2 text-xs text-red-200">
              {deliveriesError}
            </div>
          )}

          {deliveries.length === 0 ? (
            <p className="text-xs text-slate-400">
              {deliveriesLoading
                ? "Cargando historial de entregas..."
                : "No se han registrado entregas de webhooks todavía."}
            </p>
          ) : (
            <>
              <div
                tabIndex={0}
                role="region"
                aria-labelledby="webhook-deliveries-caption"
                className="hg-table-wrapper hg-scroller rounded border border-slate-800"
              >
                <table className="hg-data-table text-left text-xs">
                  <caption id="webhook-deliveries-caption" className="sr-only">
                    Historial reciente de entregas firmadas de webhooks HMAC-SHA256
                  </caption>
                  <thead className="text-[11px] uppercase tracking-wider text-slate-300">
                    <tr>
                      <th scope="col" className="border-b border-slate-800 px-3 py-2">
                        Fecha (UTC)
                      </th>
                      <th scope="col" className="border-b border-slate-800 px-3 py-2">
                        Webhook
                      </th>
                      <th scope="col" className="border-b border-slate-800 px-3 py-2">
                        Evento
                      </th>
                      <th scope="col" className="border-b border-slate-800 px-3 py-2">
                        Estado
                      </th>
                      <th scope="col" className="border-b border-slate-800 px-3 py-2 text-right">
                        HTTP
                      </th>
                      <th scope="col" className="border-b border-slate-800 px-3 py-2">
                        Payload SHA-256
                      </th>
                      <th scope="col" className="border-b border-slate-800 px-3 py-2">
                        Detalle
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {deliveries.map((item) => (
                      <tr key={item.id} className="hover:bg-slate-900">
                        <th
                          scope="row"
                          className="whitespace-nowrap px-3 py-2 font-mono text-[11px] font-normal text-slate-200 tabular-nums"
                        >
                          {item.delivered_at.replace("T", " ").slice(0, 19)}Z
                        </th>
                        <td data-label="Webhook" className="px-3 py-2 text-slate-100">
                          {webhookNameById.get(item.webhook_id) ?? item.webhook_id.slice(0, 8)}
                        </td>
                        <td data-label="Evento" className="px-3 py-2 font-mono text-[11px] text-sky-200">
                          {item.event_type}
                        </td>
                        <td data-label="Estado" className="px-3 py-2">
                          <DeliveryStatusBadge status={item.status} />
                        </td>
                        <td
                          data-label="HTTP"
                          className="px-3 py-2 text-right font-mono text-slate-200 tabular-nums"
                        >
                          {item.http_status ?? "—"}
                        </td>
                        <td
                          data-label="Payload SHA-256"
                          className="px-3 py-2 font-mono text-[11px] text-slate-300"
                        >
                          {item.payload_sha256.slice(0, 12)}…
                        </td>
                        <td data-label="Detalle" className="px-3 py-2 text-slate-300">
                          {item.error_detail ?? "OK"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <PaginationBar
                label="entregas de webhooks"
                total={deliveriesTotal}
                limit={DELIVERY_PAGE_LIMIT}
                offset={deliveriesOffset}
                disabled={deliveriesLoading}
                onPageChange={setDeliveriesOffset}
              />
            </>
          )}
        </div>
      )}

      {showDeliveries && (
        <div className="space-y-2 rounded border border-slate-800 bg-slate-950 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold text-slate-100">
              Cola de Trabajos Asíncronos (<code className="font-mono">/api/v1/ops/jobs</code>)
            </h3>
            <span className="font-mono text-[11px] text-slate-300 tabular-nums">
              Jobs: {jobsTotal}
            </span>
          </div>
          {jobsError && (
            <div role="alert" className="rounded border border-red-800 bg-red-950 p-2 text-xs text-red-200">
              {jobsError}
            </div>
          )}
          {jobs.length === 0 ? (
            !jobsError && (
              <p className="text-xs text-slate-400">
                {jobsLoading
                  ? "Cargando cola de trabajos asíncronos..."
                  : "No hay trabajos en segundo plano registrados todavía."}
              </p>
            )
          ) : (
            <ul className="divide-y divide-slate-800 text-xs">
              {jobs.map((job) => (
                <li
                  key={job.id}
                  className="flex flex-wrap items-center justify-between gap-2 py-1.5 tabular-nums"
                >
                  <span className="font-mono text-[11px] text-sky-200">{job.job_type}</span>
                  <span className="text-slate-300">
                    {job.status} · {job.progress_current}/{job.progress_total} · intento{" "}
                    {job.attempts}/{job.max_attempts}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
