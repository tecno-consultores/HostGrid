// SPDX-License-Identifier: GPL-3.0-only

export interface ParsedOpsMetrics {
  readonly hostsTotal: number | null;
  readonly hostsEolTotal: number | null;
  readonly hostsCriticalCvesTotal: number | null;
  readonly patchPlansPendingTotal: number | null;
  readonly auditLogsTotal: number | null;
  readonly authRateLimitedTotal: number | null;
  readonly httpRequestsTotal: number;
  readonly httpServerErrorsTotal: number;
  readonly webhookDeliveriesByStatus: Readonly<Record<string, number>>;
  readonly seriesCount: number;
}

const SAMPLE_LINE_RE =
  /^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?|NaN|[+-]Inf)$/;
const STATUS_LABEL_RE = /status="([^"]+)"/;

interface ParsedSample {
  readonly name: string;
  readonly labels: string;
  readonly value: number;
}

function parseSampleLine(rawLine: string): ParsedSample | null {
  const line = rawLine.trim();
  if (!line || line.startsWith("#")) return null;
  const match = SAMPLE_LINE_RE.exec(line);
  if (!match) return null;
  const name = match[1];
  const labels = match[2] ?? "";
  const value = Number(match[3]);
  if (!name || !Number.isFinite(value)) return null;
  return { name, labels, value };
}

function applyNamedGauge(target: Map<string, number>, sample: ParsedSample): void {
  if (!sample.labels) {
    target.set(sample.name, sample.value);
  }
}

function applyWebhookCounter(target: Record<string, number>, sample: ParsedSample): void {
  const statusMatch = STATUS_LABEL_RE.exec(sample.labels);
  const key = statusMatch?.[1] ?? "unknown";
  target[key] = (target[key] ?? 0) + sample.value;
}

function isServerErrorLabel(labels: string): boolean {
  const statusMatch = STATUS_LABEL_RE.exec(labels);
  return Boolean(statusMatch?.[1]?.startsWith("5"));
}

export function parsePrometheusMetrics(text: string): ParsedOpsMetrics {
  const scalars = new Map<string, number>();
  const webhookDeliveriesByStatus: Record<string, number> = {};
  let httpRequestsTotal = 0;
  let httpServerErrorsTotal = 0;
  let seriesCount = 0;

  for (const rawLine of text.split(/\r?\n/)) {
    const sample = parseSampleLine(rawLine);
    if (!sample) continue;
    seriesCount += 1;
    if (sample.name === "hostgrid_http_requests_total") {
      httpRequestsTotal += sample.value;
      if (isServerErrorLabel(sample.labels)) {
        httpServerErrorsTotal += sample.value;
      }
    } else if (sample.name === "hostgrid_webhook_deliveries_total") {
      applyWebhookCounter(webhookDeliveriesByStatus, sample);
    } else {
      applyNamedGauge(scalars, sample);
    }
  }

  return {
    hostsTotal: scalars.get("hostgrid_hosts_total") ?? null,
    hostsEolTotal: scalars.get("hostgrid_hosts_eol_total") ?? null,
    hostsCriticalCvesTotal: scalars.get("hostgrid_hosts_critical_cves_total") ?? null,
    patchPlansPendingTotal: scalars.get("hostgrid_patch_plans_pending_approval_total") ?? null,
    auditLogsTotal: scalars.get("hostgrid_audit_logs_total") ?? null,
    authRateLimitedTotal: scalars.get("hostgrid_auth_rate_limited_total") ?? null,
    httpRequestsTotal,
    httpServerErrorsTotal,
    webhookDeliveriesByStatus,
    seriesCount,
  };
}
