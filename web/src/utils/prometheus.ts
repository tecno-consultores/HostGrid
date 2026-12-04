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

const METRIC_NAME_RE = /^([a-zA-Z_:][a-zA-Z0-9_:]*)/;
const VALUE_AND_TS_RE =
  /^\s+([+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?|NaN|[+-]Inf)(?:\s+-?\d+)?$/;
const LABEL_PAIR_RE = /([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"/g;

interface ParsedSample {
  readonly name: string;
  readonly labels: ReadonlyMap<string, string>;
  readonly value: number;
}

function unescapeLabelValue(raw: string): string {
  return raw.replace(/\\(["\\n])/g, (_match, ch: string) => (ch === "n" ? "\n" : ch));
}

function extractLabelBlock(rest: string): { rawLabels: string; afterLabels: string } | null {
  if (!rest.startsWith("{")) {
    return { rawLabels: "", afterLabels: rest };
  }
  let inQuotes = false;
  let escaped = false;
  for (let i = 1; i < rest.length; i += 1) {
    const ch = rest[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inQuotes) {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      continue;
    }
    if (ch === "}" && !inQuotes) {
      return {
        rawLabels: rest.slice(1, i),
        afterLabels: rest.slice(i + 1),
      };
    }
  }
  return null;
}

function parseLabels(rawLabels: string): Map<string, string> {
  const map = new Map<string, string>();
  if (!rawLabels) return map;
  LABEL_PAIR_RE.lastIndex = 0;
  let match = LABEL_PAIR_RE.exec(rawLabels);
  while (match !== null) {
    const key = match[1];
    const val = match[2];
    if (key !== undefined && val !== undefined) {
      map.set(key, unescapeLabelValue(val));
    }
    match = LABEL_PAIR_RE.exec(rawLabels);
  }
  return map;
}

function parseSampleLine(rawLine: string): ParsedSample | null {
  const line = rawLine.trim();
  if (!line || line.startsWith("#")) return null;
  const nameMatch = METRIC_NAME_RE.exec(line);
  if (!nameMatch || !nameMatch[1]) return null;
  const name = nameMatch[1];
  const extracted = extractLabelBlock(line.slice(name.length));
  if (!extracted) return null;
  const valueMatch = VALUE_AND_TS_RE.exec(extracted.afterLabels);
  if (!valueMatch || !valueMatch[1]) return null;
  const value = Number(valueMatch[1]);
  if (!Number.isFinite(value)) return null;
  return {
    name,
    labels: parseLabels(extracted.rawLabels),
    value,
  };
}

function applyNamedGauge(target: Map<string, number>, sample: ParsedSample): void {
  if (sample.labels.size === 0) {
    target.set(sample.name, sample.value);
  }
}

function applyWebhookCounter(target: Record<string, number>, sample: ParsedSample): void {
  const key = sample.labels.get("status") ?? "unknown";
  target[key] = (target[key] ?? 0) + sample.value;
}

function isServerErrorLabel(labels: ReadonlyMap<string, string>): boolean {
  return Boolean(labels.get("status")?.startsWith("5"));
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
