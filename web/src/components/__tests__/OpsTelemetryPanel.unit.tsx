// SPDX-License-Identifier: GPL-3.0-only

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../../App";
import { setStoredToken } from "../../api/client";
import { AuthProvider } from "../../context/AuthContext";
import { OpsTelemetryPanel } from "../OpsTelemetryPanel";
import type { AlertDeliveryItem, AlertWebhookItem } from "../../types/api";

const SAMPLE_PROMETHEUS = [
  "# HELP hostgrid_http_requests_total Total HTTP requests handled.",
  "# TYPE hostgrid_http_requests_total counter",
  'hostgrid_http_requests_total{method="GET",path="/api/v1/hosts",status="200"} 14',
  'hostgrid_http_requests_total{method="POST",path="/api/v1/snapshots",status="500"} 1',
  "# TYPE hostgrid_auth_rate_limited_total counter",
  "hostgrid_auth_rate_limited_total 2",
  "# TYPE hostgrid_hosts_total gauge",
  "hostgrid_hosts_total 12",
  "hostgrid_hosts_eol_total 3",
  "hostgrid_hosts_critical_cves_total 1",
  "hostgrid_patch_plans_pending_approval_total 4",
  "hostgrid_audit_logs_total 99",
].join("\n");

const SAMPLE_WEBHOOKS: readonly AlertWebhookItem[] = [
  {
    id: "wh-11111111-2222-3333-4444-555555555555",
    name: "SOC SIEM",
    target_url: "https://siem.example.com/hook",
    events: ["cve.critical_exposed"],
    is_active: true,
    vault_kid: "k1",
    created_at: "2026-11-28T23:00:00.000Z",
    updated_at: "2026-11-28T23:00:00.000Z",
  },
];

const SAMPLE_DELIVERIES: readonly AlertDeliveryItem[] = [
  {
    id: "d-1",
    webhook_id: "wh-11111111-2222-3333-4444-555555555555",
    event_type: "ops.test",
    payload_sha256: "a".repeat(64),
    status: "delivered",
    http_status: 200,
    error_detail: null,
    delivered_at: "2026-11-28T23:01:00.000Z",
  },
  {
    id: "d-2",
    webhook_id: "wh-unknown-9999",
    event_type: "cve.critical_exposed",
    payload_sha256: "b".repeat(64),
    status: "failed",
    http_status: 502,
    error_detail: "Bad Gateway",
    delivered_at: "2026-11-28T23:02:00.000Z",
  },
  {
    id: "d-3",
    webhook_id: "wh-unknown-8888",
    event_type: "hardening.score_drop",
    payload_sha256: "c".repeat(64),
    status: "skipped_ssrf",
    http_status: null,
    error_detail: "Private IP blocked",
    delivered_at: "2026-11-28T23:03:00.000Z",
  },
  {
    id: "d-4",
    webhook_id: "wh-unknown-7777",
    event_type: "patch_plan.rolled_back",
    payload_sha256: "d".repeat(64),
    status: "queued",
    http_status: null,
    error_detail: null,
    delivered_at: "2026-11-28T23:04:00.000Z",
  },
];

afterEach(() => {
  setStoredToken(null);
  vi.restoreAllMocks();
});

describe("OpsTelemetryPanel", () => {
  it("loads and renders Prometheus KPIs, raw exposition, and webhook delivery history", async () => {
    let calls = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      calls += 1;
      if (url.endsWith("/api/v1/ops/metrics")) {
        return Promise.resolve(
          new Response(SAMPLE_PROMETHEUS, {
            status: 200,
            headers: { "Content-Type": "text/plain; version=0.0.4" },
          })
        );
      }
      if (url.includes("/api/v1/ops/jobs")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: [
                {
                  id: "job-1",
                  job_type: "cve.rescan_fleet",
                  status: "completed",
                  progress_current: 3,
                  progress_total: 3,
                  attempts: 1,
                  max_attempts: 3,
                  result: { hosts_rescanned: 3 },
                  error_detail: null,
                  created_at: "2026-12-21T18:00:00Z",
                  updated_at: "2026-12-21T18:00:02Z",
                  finished_at: "2026-12-21T18:00:02Z",
                },
              ],
              total: 1,
              limit: 10,
              offset: 0,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          )
        );
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({ items: SAMPLE_DELIVERIES, total: 4, limit: 50, offset: 0 }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        )
      );
    });

    const user = userEvent.setup();
    render(<OpsTelemetryPanel webhooks={SAMPLE_WEBHOOKS} />);

    expect(await screen.findByText("12")).toBeInTheDocument();
    expect(screen.getByText("99")).toBeInTheDocument();
    expect(screen.getByText("15 (1 5xx)")).toBeInTheDocument();
    expect(screen.getByText("SOC SIEM")).toBeInTheDocument();
    expect(screen.getByText("Entregado")).toBeInTheDocument();
    expect(screen.getByText("Fallido")).toBeInTheDocument();
    expect(screen.getByText("Bloqueado SSRF")).toBeInTheDocument();
    expect(screen.getByText("queued")).toBeInTheDocument();
    expect(screen.getByText("Bad Gateway")).toBeInTheDocument();
    expect(screen.getByText("Total: 4")).toBeInTheDocument();
    expect(screen.getByText("cve.rescan_fleet")).toBeInTheDocument();
    expect(screen.getByText("Jobs: 1")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Refrescar telemetría/i }));
    await waitFor(() => {
      expect(calls).toBeGreaterThanOrEqual(4);
    });
  });

  it("renders empty states and error alerts cleanly", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/ops/metrics")) {
        return Promise.resolve(
          new Response(JSON.stringify({ detail: "Sin permisos de métricas" }), {
            status: 403,
            headers: { "Content-Type": "application/json" },
          })
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ detail: "Error listando entregas" }), {
          status: 500,
          headers: { "Content-Type": "application/json" },
        })
      );
    });

    render(<OpsTelemetryPanel webhooks={[]} />);

    const alerts = await screen.findAllByRole("alert");
    expect(alerts.some((el) => el.textContent?.includes("Sin permisos de métricas"))).toBe(true);
    expect(alerts.some((el) => el.textContent?.includes("Error listando entregas"))).toBe(true);
  });

  it("shows empty notice when no prometheus series or deliveries exist", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/ops/metrics")) {
        return Promise.resolve(new Response("", { status: 200 }));
      }
      return Promise.resolve(
        new Response(JSON.stringify({ items: [], total: 0, limit: 50, offset: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    });

    render(<OpsTelemetryPanel webhooks={[]} />);

    expect(
      await screen.findByText(/Aún no hay series Prometheus disponibles/i)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/No se han registrado entregas de webhooks todavía/i)
    ).toBeInTheDocument();
  });

  it("handles showDeliveries=false, missing total fallback, and non-ApiError network failures", async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, "fetch")
      .mockRejectedValueOnce(new Error("metrics network down"))
      .mockRejectedValueOnce(new Error("deliveries network down"))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ items: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );

    const { unmount } = render(<OpsTelemetryPanel webhooks={[]} showDeliveries={true} />);
    expect(await screen.findByText(/Error consultando métricas operativas/i)).toBeInTheDocument();
    expect(await screen.findByText(/Error consultando entregas de webhooks/i)).toBeInTheDocument();
    unmount();

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/ops/metrics")) {
        return Promise.resolve(new Response(SAMPLE_PROMETHEUS, { status: 200 }));
      }
      return Promise.resolve(
        new Response(JSON.stringify({ items: SAMPLE_DELIVERIES }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    });

    const rNoDel = render(<OpsTelemetryPanel webhooks={[]} showDeliveries={false} />);
    expect(await screen.findByText("12")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Refrescar telemetría/i }));
    expect(fetchSpy).not.toHaveBeenCalledWith(expect.stringContaining("/alerts/deliveries"), expect.anything());
    rNoDel.unmount();

    render(<OpsTelemetryPanel webhooks={[]} showDeliveries={true} />);
    expect(await screen.findByText("Total: 4")).toBeInTheDocument();
  });

  it("H-05: surfaces /api/v1/ops/jobs errors via alert, disables refresh during jobsLoading, and cancels out-of-order delayed responses", async () => {
    // 1. /ops/jobs failure (ApiError and generic Error) surfaces role="alert" instead of empty state
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/ops/metrics")) {
        return Promise.resolve(new Response(SAMPLE_PROMETHEUS, { status: 200 }));
      }
      if (url.includes("/api/v1/alerts/deliveries")) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: [], total: 0, limit: 25, offset: 0 }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ detail: "Cola de jobs no disponible" }), {
          status: 503,
          headers: { "Content-Type": "application/json" },
        })
      );
    });

    const rApiErr = render(<OpsTelemetryPanel webhooks={[]} />);
    expect(await screen.findByText(/Cola de jobs no disponible/i)).toBeInTheDocument();
    expect(screen.queryByText(/No hay trabajos en segundo plano/i)).not.toBeInTheDocument();
    rApiErr.unmount();

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/ops/metrics")) {
        return Promise.resolve(new Response(SAMPLE_PROMETHEUS, { status: 200 }));
      }
      if (url.includes("/api/v1/alerts/deliveries")) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: [], total: 0, limit: 25, offset: 0 }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })
        );
      }
      return Promise.reject(new Error("jobs network error"));
    });

    const rNetErr = render(<OpsTelemetryPanel webhooks={[]} />);
    expect(
      await screen.findByText(/Error consultando cola de trabajos asíncronos/i)
    ).toBeInTheDocument();
    rNetErr.unmount();

    // 2. Out-of-order delayed responses are aborted on refreshToken change & refresh button disabled during jobsLoading
    const capturedSignals: { metrics: AbortSignal[]; deliveries: AbortSignal[]; jobs: AbortSignal[] } = {
      metrics: [],
      deliveries: [],
      jobs: [],
    };
    let jobsCall = 0;
    let resolveSlowJob!: (resp: Response) => void;
    let metricsCall = 0;
    let deliveriesCall = 0;

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      const signal = init?.signal;
      if (url.endsWith("/api/v1/ops/metrics")) {
        if (signal) capturedSignals.metrics.push(signal);
        metricsCall += 1;
        if (metricsCall === 1) {
          return new Promise<Response>((_res, rej) => {
            signal?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
          });
        }
        return Promise.resolve(new Response(SAMPLE_PROMETHEUS, { status: 200 }));
      }
      if (url.includes("/api/v1/alerts/deliveries")) {
        if (signal) capturedSignals.deliveries.push(signal);
        deliveriesCall += 1;
        if (deliveriesCall === 1) {
          return new Promise<Response>((_res, rej) => {
            signal?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
          });
        }
        return Promise.resolve(
          new Response(JSON.stringify({ items: SAMPLE_DELIVERIES, total: 4, limit: 25, offset: 0 }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })
        );
      }
      if (signal) capturedSignals.jobs.push(signal);
      jobsCall += 1;
      if (jobsCall === 1) {
        return new Promise<Response>((res, rej) => {
          resolveSlowJob = res;
          signal?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
        });
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            items: [
              {
                id: "job-fresh",
                job_type: "eol.reevaluate_fleet",
                status: "completed",
                progress_current: 2,
                progress_total: 2,
                attempts: 1,
                max_attempts: 3,
                result: null,
                error_detail: null,
                created_at: "2026-12-29T18:00:00Z",
                updated_at: "2026-12-29T18:00:01Z",
                finished_at: "2026-12-29T18:00:01Z",
              },
            ],
            total: 1,
            limit: 10,
            offset: 0,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        )
      );
    });

    const { rerender } = render(<OpsTelemetryPanel webhooks={SAMPLE_WEBHOOKS} refreshToken={0} />);
    await waitFor(() => expect(capturedSignals.jobs).toHaveLength(1));
    expect(screen.getByRole("button", { name: /Actualizando/i })).toBeDisabled();

    // Supersede first slow batch with refreshToken=1 -> all 3 initial controllers must abort
    rerender(<OpsTelemetryPanel webhooks={SAMPLE_WEBHOOKS} refreshToken={1} />);
    expect(capturedSignals.metrics[0]?.aborted).toBe(true);
    expect(capturedSignals.deliveries[0]?.aborted).toBe(true);
    expect(capturedSignals.jobs[0]?.aborted).toBe(true);

    // Late resolution of aborted job promise cannot overwrite fresh data
    resolveSlowJob(new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 }));
    expect(await screen.findByText("eol.reevaluate_fleet")).toBeInTheDocument();
    expect(screen.getByText("12")).toBeInTheDocument();
  });

  it("M-10: /telemetry fetches webhooks for operator/admin and displays webhook names instead of UUID prefixes", async () => {
    setStoredToken("jwt-op-telemetry");
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/me")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: "u-op",
              username: "op_tel",
              email: "op@example.local",
              role: "operator",
              is_active: true,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          )
        );
      }
      if (url.startsWith("/api/v1/alerts/webhooks")) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: SAMPLE_WEBHOOKS, total: 1, limit: 100, offset: 0 }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })
        );
      }
      if (url.endsWith("/api/v1/ops/metrics")) {
        return Promise.resolve(new Response(SAMPLE_PROMETHEUS, { status: 200 }));
      }
      if (url.includes("/api/v1/alerts/deliveries")) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: [SAMPLE_DELIVERIES[0]], total: 1, limit: 25, offset: 0 }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ items: [], total: 0, limit: 10, offset: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    });

    const rOk = render(
      <MemoryRouter initialEntries={["/telemetry"]}>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );
    expect(await screen.findByText("SOC SIEM")).toBeInTheDocument();
    expect(screen.queryByText("wh-11111")).not.toBeInTheDocument();
    rOk.unmount();

    // Error branches on /telemetry webhook lookup (ApiError, generic Error, non-array items, abort on unmount)
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/me")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: "u-op",
              username: "op_tel",
              email: "op@example.local",
              role: "operator",
              is_active: true,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          )
        );
      }
      if (url.startsWith("/api/v1/alerts/webhooks")) {
        return Promise.resolve(
          new Response(JSON.stringify({ detail: "Fallo listado webhooks" }), {
            status: 500,
            headers: { "Content-Type": "application/json" },
          })
        );
      }
      if (url.endsWith("/api/v1/ops/metrics")) {
        return Promise.resolve(new Response(SAMPLE_PROMETHEUS, { status: 200 }));
      }
      return Promise.resolve(
        new Response(JSON.stringify({ items: [], total: 0, limit: 25, offset: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    });

    const rErr1 = render(
      <MemoryRouter initialEntries={["/telemetry"]}>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );
    expect(await screen.findByText(/Fallo listado webhooks/i)).toBeInTheDocument();
    rErr1.unmount();

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/me")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: "u-op",
              username: "op_tel",
              email: "op@example.local",
              role: "operator",
              is_active: true,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          )
        );
      }
      if (url.startsWith("/api/v1/alerts/webhooks")) {
        return Promise.reject(new Error("wh net err"));
      }
      if (url.endsWith("/api/v1/ops/metrics")) {
        return Promise.resolve(new Response(SAMPLE_PROMETHEUS, { status: 200 }));
      }
      return Promise.resolve(
        new Response(JSON.stringify({ items: [], total: 0, limit: 25, offset: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    });

    const rErr2 = render(
      <MemoryRouter initialEntries={["/telemetry"]}>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );
    expect(
      await screen.findByText(/Error cargando nombres de webhooks de alertas/i)
    ).toBeInTheDocument();
    rErr2.unmount();

    // Non-array items fallback + unmount abort ignore
    let capturedAbort: AbortSignal | undefined;
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/me")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: "u-op",
              username: "op_tel",
              email: "op@example.local",
              role: "operator",
              is_active: true,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          )
        );
      }
      if (url.startsWith("/api/v1/alerts/webhooks")) {
        capturedAbort = init?.signal ?? undefined;
        return new Promise<Response>((_res, rej) => {
          init?.signal?.addEventListener("abort", () =>
            rej(new DOMException("Aborted", "AbortError"))
          );
        });
      }
      return Promise.resolve(new Response("", { status: 200 }));
    });
    const rAbort = render(
      <MemoryRouter initialEntries={["/telemetry"]}>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );
    await waitFor(() => expect(capturedAbort).toBeDefined());
    rAbort.unmount();
    expect(capturedAbort?.aborted).toBe(true);

    // Non-array webhooks items fallback
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/me")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: "u-op",
              username: "op_tel",
              email: "op@example.local",
              role: "operator",
              is_active: true,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          )
        );
      }
      if (url.startsWith("/api/v1/alerts/webhooks")) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: null }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })
        );
      }
      if (url.endsWith("/api/v1/ops/metrics")) {
        return Promise.resolve(new Response(SAMPLE_PROMETHEUS, { status: 200 }));
      }
      return Promise.resolve(
        new Response(JSON.stringify({ items: [], total: 0, limit: 25, offset: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    });
    const rNullItems = render(
      <MemoryRouter initialEntries={["/telemetry"]}>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );
    expect(await screen.findByText("12")).toBeInTheDocument();
    rNullItems.unmount();
  });
});
