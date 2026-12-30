// SPDX-License-Identifier: GPL-3.0-only

import { describe, expect, it } from "vitest";
import { parsePrometheusMetrics } from "../prometheus";

describe("parsePrometheusMetrics", () => {
  it("parses HostGrid fleet gauges, HTTP totals/5xx, and webhook delivery counters", () => {
    const raw = [
      "# HELP hostgrid_http_requests_total Total HTTP requests handled.",
      "# TYPE hostgrid_http_requests_total counter",
      'hostgrid_http_requests_total{method="GET",path="/api/v1/hosts",status="200"} 12',
      'hostgrid_http_requests_total{method="POST",path="/api/v1/auth/login",status="429"} 3',
      'hostgrid_http_requests_total{method="POST",path="/api/v1/snapshots",status="503"} 2',
      "hostgrid_auth_rate_limited_total 3",
      'hostgrid_webhook_deliveries_total{status="delivered"} 4',
      'hostgrid_webhook_deliveries_total{status="failed"} 1',
      'hostgrid_webhook_deliveries_total{status="skipped_ssrf"} 2',
      "# TYPE hostgrid_hosts_total gauge",
      "hostgrid_hosts_total 18",
      "hostgrid_hosts_eol_total 2",
      "hostgrid_hosts_critical_cves_total 5",
      "hostgrid_patch_plans_pending_approval_total 1",
      "hostgrid_audit_logs_total 420",
      "invalid line without numeric value",
      "hostgrid_non_finite NaN",
      'hostgrid_webhook_deliveries_total{other="x"} 1',
    ].join("\n");

    const parsed = parsePrometheusMetrics(raw);

    expect(parsed.hostsTotal).toBe(18);
    expect(parsed.hostsEolTotal).toBe(2);
    expect(parsed.hostsCriticalCvesTotal).toBe(5);
    expect(parsed.patchPlansPendingTotal).toBe(1);
    expect(parsed.auditLogsTotal).toBe(420);
    expect(parsed.authRateLimitedTotal).toBe(3);
    expect(parsed.httpRequestsTotal).toBe(17);
    expect(parsed.httpServerErrorsTotal).toBe(2);
    expect(parsed.webhookDeliveriesByStatus).toEqual({
      delivered: 4,
      failed: 1,
      skipped_ssrf: 2,
      unknown: 1,
    });
    expect(parsed.seriesCount).toBe(13);
  });

  it("returns nulls and zero totals for empty or non-prometheus text", () => {
    const parsed = parsePrometheusMetrics('{"items":[]}');

    expect(parsed.hostsTotal).toBeNull();
    expect(parsed.hostsEolTotal).toBeNull();
    expect(parsed.hostsCriticalCvesTotal).toBeNull();
    expect(parsed.patchPlansPendingTotal).toBeNull();
    expect(parsed.auditLogsTotal).toBeNull();
    expect(parsed.authRateLimitedTotal).toBeNull();
    expect(parsed.httpRequestsTotal).toBe(0);
    expect(parsed.httpServerErrorsTotal).toBe(0);
    expect(parsed.webhookDeliveriesByStatus).toEqual({});
    expect(parsed.seriesCount).toBe(0);
  });

  it("parses labels containing {id} route templates, escaped quotes, and optional timestamps", () => {
    const raw = [
      'hostgrid_http_requests_total{method="GET",path="/api/v1/hosts/{id}",status="200"} 11',
      'hostgrid_http_requests_total{method="GET",path="/api/v1/hosts/{id}/snapshots",status="500"} 2 1733340000123',
      'hostgrid_http_requests_total{method="POST",path="/api/v1/patching/plans/{id}/cancel",status="200"} 1 1733340000999',
      'hostgrid_webhook_deliveries_total{status="delivered",note="quote \\"{ok}\\""} 3 1733340001000',
      "hostgrid_hosts_total 7 1733340001000",
    ].join("\n");

    const parsed = parsePrometheusMetrics(raw);

    expect(parsed.hostsTotal).toBe(7);
    expect(parsed.httpRequestsTotal).toBe(14);
    expect(parsed.httpServerErrorsTotal).toBe(2);
    expect(parsed.webhookDeliveriesByStatus).toEqual({ delivered: 3 });
    expect(parsed.seriesCount).toBe(5);
  });

  it("rejects malformed label blocks/non-finite values, preserves scalar gauge isolation, unescapes \\n/\\\\, and aggregates repeated statuses", () => {
    const raw = [
      "",
      "   # comment ending with number 5",
      'hostgrid_hosts_total{unclosed="1" 99',
      "  hostgrid_hosts_total 12  ",
      'hostgrid_hosts_total{env="prod"} 999',
      "hostgrid_inf +Inf",
      "hostgrid_ninf -Inf",
      "123invalid 1",
      'hostgrid_http_requests_total{method="GET"} 1',
      'hostgrid_http_requests_total{status="205"} 4',
      'hostgrid_http_requests_total{status="405"} 6',
      'hostgrid_http_requests_total{status="502"} 3',
      'hostgrid_http_requests_total{status_code="200",status="200"} 1',
      "hostgrid_hosts_total 77 notatimestamp",
      'hostgrid_webhook_deliveries_total{1bad="ignored"} 9',
      'hostgrid_webhook_deliveries_total{status="delivered"} 2',
      'hostgrid_webhook_deliveries_total{status="delivered"} 5',
      'hostgrid_webhook_deliveries_total{status="a\\nb\\\\c\\"q"} 1',
    ].join("\r\n");

    const parsed = parsePrometheusMetrics(raw);
    expect(parsed.hostsTotal).toBe(12);
    expect(parsed.httpRequestsTotal).toBe(15);
    expect(parsed.httpServerErrorsTotal).toBe(3);
    expect(parsed.webhookDeliveriesByStatus).toEqual({
      unknown: 9,
      delivered: 7,
      'a\nb\\c"q': 1,
    });
    expect(parsed.seriesCount).toBe(11);
  });
});
