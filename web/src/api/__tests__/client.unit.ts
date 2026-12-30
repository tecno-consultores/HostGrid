// SPDX-License-Identifier: GPL-3.0-only

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  createIdempotencyKey,
  DEFAULT_TIMEOUT_MS,
  getStoredToken,
  hostGridApi,
  registerUnauthorizedHandler,
  setStoredToken,
  UPLOAD_TIMEOUT_MS,
} from "../client";

function mockResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  const raw = typeof body === "string" ? body : JSON.stringify(body);
  return new Response(status === 204 ? null : raw, {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

describe("hostGridApi client resilience", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
    setStoredToken(null);
    registerUnauthorizedHandler(null);
  });

  it("parses Retry-After on HTTP 429 and array Pydantic detail on 422", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        mockResponse({ detail: "Demasiados intentos" }, 429, { "Retry-After": "45" })
      )
      .mockResolvedValueOnce(
        mockResponse(
          { detail: [{ loc: ["body", "password"], msg: "String should have at least 15 characters" }] },
          422
        )
      );

    await expect(hostGridApi.login("admin", "bad")).rejects.toMatchObject({
      name: "ApiError",
      status: 429,
      retryAfterSeconds: 45,
      detail: "Demasiados intentos (Reintenta en 45s)",
    });

    await expect(
      hostGridApi.changePassword({ current_password: "old", new_password: "short" })
    ).rejects.toMatchObject({
      status: 422,
      detail: "body.password: String should have at least 15 characters",
    });

    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it("supports AbortSignal cancellation and timeout error (408)", async () => {
    const controller = new AbortController();
    controller.abort();

    vi.spyOn(globalThis, "fetch").mockImplementation((_url, init) => {
      if (init?.signal?.aborted) {
        return Promise.reject(new DOMException("Aborted", "AbortError"));
      }
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () =>
          reject(new DOMException("Aborted", "AbortError"))
        );
      });
    });

    await expect(hostGridApi.listHosts({}, { signal: controller.signal })).rejects.toThrow(/Aborted/i);

    vi.useFakeTimers();
    const pending = hostGridApi.me();
    const assertion = expect(pending).rejects.toMatchObject({
      status: 408,
      detail: "Tiempo de espera agotado al contactar el Control Plane.",
    });
    await vi.advanceTimersByTimeAsync(15_100);
    await assertion;
  });

  it("calls v0.2.0 lifecycle CRUD, refresh, recovery regen, and binary bundle download endpoints", async () => {
    setStoredToken("tok-123");
    expect(getStoredToken()).toBe("tok-123");
    expect(createIdempotencyKey()).toMatch(/^[0-9a-f-]{36}$/i);

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/download?arch=noarch")) {
        return new Response("tar-bytes", {
          status: 200,
          headers: { "X-HostGrid-SHA256": "abc123" },
        });
      }
      if (url.includes("/hosts/h1") || url.includes("/enrollments/tokens/t1")) {
        return mockResponse(null, 204);
      }
      return mockResponse({ ok: true }, 200);
    });

    await hostGridApi.refreshSession();
    await hostGridApi.regenerateRecoveryCodes("123456");
    await hostGridApi.updateHost("h2", { hostname: "srv-new", environment: "dmz" });
    await hostGridApi.deleteHost("h1");
    await hostGridApi.listEnrollmentTokens(20, 10);
    await hostGridApi.deleteEnrollmentToken("t1");
    await hostGridApi.listToolBundles(25, 0);
    await hostGridApi.updateToolBundle("b1", { is_active: false });
    const dl = await hostGridApi.downloadToolBundle("lynis", "3.1.4", "noarch");
    expect(dl.sha256).toBe("abc123");
    await hostGridApi.getPatchPlan("p1");
    await hostGridApi.cancelPatchPlan("p1", "Ventana pospuesta");
    await hostGridApi.updateAlertWebhook("w1", { is_active: false });
    await hostGridApi.syncCveAdvisories({
      advisories: [{ cve_id: "CVE-2026-0001", ecosystem: "Debian:12", package_name: "openssl" }],
    });

    expect(fetchSpy).toHaveBeenCalled();
  });

  it("invokes unauthorized handler on 401 for protected routes but skips login", async () => {
    const onUnauthorized = vi.fn();
    registerUnauthorizedHandler(onUnauthorized);
    vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      mockResponse({ title: "Unauthorized" }, 401)
    );

    await expect(hostGridApi.login("u", "p")).rejects.toMatchObject({
      status: 401,
      detail: "Unauthorized",
    });
    await expect(hostGridApi.verifyMfaLogin("c", "123456")).rejects.toBeInstanceOf(ApiError);
    await expect(hostGridApi.logout()).rejects.toBeInstanceOf(ApiError);
    await expect(
      hostGridApi.changePassword({ current_password: "a", new_password: "b" })
    ).rejects.toBeInstanceOf(ApiError);
    expect(onUnauthorized).not.toHaveBeenCalled();

    await expect(hostGridApi.me()).rejects.toBeInstanceOf(ApiError);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it("injects Bearer and Content-Type headers properly, trims Step-Up codes, handles 205, and avoids duplicate Retry-After suffix", async () => {
    setStoredToken("tok-hdr");
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        mockResponse({ detail: "Espera 45 segundos" }, 429, { "Retry-After": "45" })
      )
      .mockResolvedValueOnce(
        mockResponse({ detail: "Cero" }, 429, { "Retry-After": "0" })
      )
      .mockResolvedValueOnce(new Response(null, { status: 205 }))
      .mockResolvedValueOnce(new Response("metrics", { status: 200 }))
      .mockResolvedValueOnce(new Response("bytes", { status: 200, headers: { "X-HostGrid-SHA256": "deadbeef" } }))
      .mockResolvedValueOnce(mockResponse({ ok: true }, 200))
      .mockResolvedValueOnce(mockResponse({ ok: true }, 200));

    await expect(hostGridApi.me()).rejects.toMatchObject({
      status: 429,
      retryAfterSeconds: 45,
      detail: "Espera 45 segundos",
    });
    await expect(hostGridApi.me()).rejects.toMatchObject({
      status: 429,
      retryAfterSeconds: 0,
      detail: "Cero (Reintenta en 0s)",
    });
    expect(await hostGridApi.deleteHost("h-205")).toBeUndefined();
    expect(await hostGridApi.getOpsMetrics()).toBe("metrics");
    const blobRes = await hostGridApi.downloadToolBundle("lynis", "3.1.4");
    expect(blobRes.sha256).toBe("deadbeef");
    await hostGridApi.rotateVaultSecrets("  123456  ");
    await hostGridApi.importBundle(new File(["x"], "a.bundle"));

    const textHeaders = fetchSpy.mock.calls[3]?.[1]?.headers as Headers;
    expect(textHeaders.get("Authorization")).toBe("Bearer tok-hdr");
    const blobHeaders = fetchSpy.mock.calls[4]?.[1]?.headers as Headers;
    expect(blobHeaders.get("Authorization")).toBe("Bearer tok-hdr");
    const stepUpHeadersSent = fetchSpy.mock.calls[5]?.[1]?.headers as Headers;
    expect(stepUpHeadersSent.get("X-HostGrid-StepUp-Code")).toBe("123456");
    const formHeaders = fetchSpy.mock.calls[6]?.[1]?.headers as Headers;
    expect(formHeaders.has("Content-Type")).toBe(false);
  });

  it("validates Retry-After whitespace/regex/date bounds, whitespace Step-Up skip, and all formatProblemDetail edge shapes", async () => {
    const futureDate = new Date(Date.now() + 90_000).toUTCString();
    const pastDate = new Date(Date.now() - 60_000).toUTCString();
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(mockResponse({ detail: "  Trimmed  " }, 429, { "Retry-After": " 12 " }))
      .mockResolvedValueOnce(mockResponse({ detail: "Bad num" }, 429, { "Retry-After": "abc12" }))
      .mockResolvedValueOnce(mockResponse({ detail: "Bad tail" }, 429, { "Retry-After": "12abc" }))
      .mockResolvedValueOnce(mockResponse({ detail: "Future date" }, 429, { "Retry-After": futureDate }))
      .mockResolvedValueOnce(mockResponse({ detail: "Past date" }, 429, { "Retry-After": pastDate }))
      .mockResolvedValueOnce(mockResponse("raw-string-problem", 500))
      .mockResolvedValueOnce(mockResponse({ detail: "   ", title: "  Title Fallback  " }, 400))
      .mockResolvedValueOnce(mockResponse({ detail: [], title: "Empty Detail Array" }, 400))
      .mockResolvedValueOnce(
        mockResponse(
          { detail: [null, 42, { loc: ["a"], msg: 999 }, { loc: "not-arr", msg: "OnlyMsg" }] },
          422
        )
      )
      .mockResolvedValueOnce(mockResponse({ ok: true }, 200));

    await expect(hostGridApi.me()).rejects.toMatchObject({
      retryAfterSeconds: 12,
      detail: "Trimmed (Reintenta en 12s)",
    });
    await expect(hostGridApi.me()).rejects.toMatchObject({ retryAfterSeconds: null });
    await expect(hostGridApi.me()).rejects.toMatchObject({ retryAfterSeconds: null });
    try {
      await hostGridApi.me();
    } catch (e) {
      const err = e as ApiError;
      expect(err.retryAfterSeconds).toBeGreaterThanOrEqual(85);
      expect(err.retryAfterSeconds).toBeLessThanOrEqual(95);
    }
    await expect(hostGridApi.me()).rejects.toMatchObject({ retryAfterSeconds: 0 });
    await expect(hostGridApi.me()).rejects.toMatchObject({ detail: "Error HTTP 500" });
    await expect(hostGridApi.me()).rejects.toMatchObject({ detail: "Title Fallback" });
    await expect(hostGridApi.me()).rejects.toMatchObject({ detail: "Empty Detail Array" });
    await expect(hostGridApi.me()).rejects.toMatchObject({ detail: "OnlyMsg" });

    // Whitespace-only Step-Up code must NOT set X-HostGrid-StepUp-Code
    await hostGridApi.rotateVaultSecrets("   ");
    const lastHeaders = fetchSpy.mock.calls[9]?.[1]?.headers as Headers;
    expect(lastHeaders.has("X-HostGrid-StepUp-Code")).toBe(false);
  });

  it("enforces exact Authorization/Content-Type injection, 500 non-logout/non-retry-after guards, and cleanup of timeout & AbortSignal listeners", async () => {
    const onUnauthorized = vi.fn();
    registerUnauthorizedHandler(onUnauthorized);
    const clearTimeoutSpy = vi.spyOn(window, "clearTimeout");

    const controller = new AbortController();
    const addSpy = vi.spyOn(controller.signal, "addEventListener");
    const removeSpy = vi.spyOn(controller.signal, "removeEventListener");

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(mockResponse({ detail: "Server down" }, 500, { "Retry-After": "30" }))
      .mockResolvedValueOnce(mockResponse({ detail: "Slow down" }, 429))
      .mockResolvedValueOnce(mockResponse({ ok: true }, 200))
      .mockResolvedValueOnce(mockResponse({ items: [], total: 0, limit: 25, offset: 0 }, 200))
      .mockResolvedValueOnce(mockResponse({ ok: true }, 200));

    // 500 with Retry-After must neither trigger unauthorizedListener nor parse Retry-After
    await expect(hostGridApi.me()).rejects.toMatchObject({
      status: 500,
      retryAfterSeconds: null,
      detail: "Server down",
    });
    expect(onUnauthorized).not.toHaveBeenCalled();

    // 429 without Retry-After header must not append "(Reintenta en ...)"
    await expect(hostGridApi.me()).rejects.toMatchObject({
      status: 429,
      retryAfterSeconds: null,
      detail: "Slow down",
    });

    // Without token: Authorization header must be absent; JSON body gets Content-Type: application/json
    setStoredToken(null);
    await hostGridApi.login("u", "p");
    const loginHeaders = fetchSpy.mock.calls[2]?.[1]?.headers as Headers;
    expect(loginHeaders.has("Authorization")).toBe(false);
    expect(loginHeaders.get("Content-Type")).toBe("application/json");

    // With token + external AbortSignal: Authorization set, GET has no Content-Type, listener added { once: true } and removed, timer cleared
    setStoredToken("tok-exact");
    await hostGridApi.listHosts({}, { signal: controller.signal });
    const listHeaders = fetchSpy.mock.calls[3]?.[1]?.headers as Headers;
    expect(listHeaders.get("Authorization")).toBe("Bearer tok-exact");
    expect(listHeaders.has("Content-Type")).toBe(false);
    expect(addSpy).toHaveBeenCalledWith("abort", expect.any(Function), { once: true });
    expect(removeSpy).toHaveBeenCalledWith("abort", expect.any(Function));
    expect(clearTimeoutSpy).toHaveBeenCalled();

    // Text request without token leaves Authorization absent
    setStoredToken(null);
    await hostGridApi.getOpsMetrics();
    const unauthTextHeaders = fetchSpy.mock.calls[4]?.[1]?.headers as Headers;
    expect(unauthTextHeaders.has("Authorization")).toBe(false);
  });

  it("handles HTTP-date Retry-After, non-JSON/string-array/title/msg error payloads, storage failures, and text/blob error paths", async () => {
    const futureDate = new Date(Date.now() + 90_000).toUTCString();
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        mockResponse({ detail: ["Primer error", { msg: "Solo mensaje" }, {}] }, 429, {
          "Retry-After": futureDate,
        })
      )
      .mockResolvedValueOnce(
        mockResponse({ detail: "Sin cabecera" }, 429, { "Retry-After": "not-a-date" })
      )
      .mockResolvedValueOnce(new Response("plain text error", { status: 502 }))
      .mockResolvedValueOnce(mockResponse(null, 500))
      .mockResolvedValueOnce(mockResponse({ detail: "No autorizado texto" }, 401))
      .mockResolvedValueOnce(mockResponse({ detail: "Bundle corrupto" }, 500))
      .mockResolvedValueOnce(new Response("# Report", { status: 200 }));

    await expect(hostGridApi.me()).rejects.toMatchObject({
      status: 429,
      detail: expect.stringContaining("Primer error; Solo mensaje"),
    });
    await expect(hostGridApi.me()).rejects.toMatchObject({
      status: 429,
      retryAfterSeconds: null,
    });
    await expect(hostGridApi.me()).rejects.toMatchObject({
      status: 502,
      detail: "Error HTTP 502",
    });
    await expect(hostGridApi.me()).rejects.toMatchObject({
      status: 500,
      detail: "Error HTTP 500",
    });
    await expect(hostGridApi.exportHostTextReport("h1", "markdown")).rejects.toMatchObject({
      status: 401,
      detail: "No autorizado texto",
    });
    await expect(hostGridApi.downloadToolBundle("lynis", "3.1.4")).rejects.toMatchObject({
      status: 500,
      detail: "Bundle corrupto",
    });
    expect(await hostGridApi.exportHostTextReport("h1", "markdown")).toBe("# Report");

    // Storage failure fallback
    const getItemSpy = vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("denied");
    });
    const setItemSpy = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("denied");
    });
    expect(getStoredToken()).toBeNull();
    expect(() => setStoredToken("abc")).not.toThrow();
    getItemSpy.mockRestore();
    setItemSpy.mockRestore();
  });

  it("aborts in-flight fetch when external AbortSignal fires after request starts", async () => {
    const controller = new AbortController();
    vi.spyOn(globalThis, "fetch").mockImplementation((_url, init) => {
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () =>
          reject(new DOMException("External abort", "AbortError"))
        );
      });
    });

    const req = hostGridApi.listHosts(
      { os_family: "debian", eol_status: "eol", connectivity_mode: "lan", repo_access_ok: "true", search: "srv" },
      { limit: 10, offset: 5, signal: controller.signal }
    );
    controller.abort();
    await expect(req).rejects.toThrow(/External abort/i);
  });

  it("REQ-004: enforces UPLOAD_TIMEOUT_MS (180s) for importBundle and registerToolBundle without aborting at 15s", async () => {
    expect(DEFAULT_TIMEOUT_MS).toBe(15_000);
    expect(UPLOAD_TIMEOUT_MS).toBe(180_000);

    vi.useFakeTimers();
    try {
      const signals: AbortSignal[] = [];
      vi.spyOn(globalThis, "fetch").mockImplementation((_url, init) => {
        if (init?.signal) {
          signals.push(init.signal);
        }
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () =>
            reject(new DOMException("Aborted", "AbortError"))
          );
        });
      });

      // 1. importBundle must survive 15s default timeout and abort strictly at 180s
      let bundleSettled = false;
      const bundleReq = hostGridApi.importBundle(new File(["payload"], "snap.bundle"));
      bundleReq.then(
        () => {
          bundleSettled = true;
        },
        () => {
          bundleSettled = true;
        }
      );

      await vi.advanceTimersByTimeAsync(DEFAULT_TIMEOUT_MS + 1_000);
      expect(bundleSettled).toBe(false);
      expect(signals[0]?.aborted).toBe(false);

      await vi.advanceTimersByTimeAsync(UPLOAD_TIMEOUT_MS - DEFAULT_TIMEOUT_MS - 2_000);
      expect(bundleSettled).toBe(false);
      expect(signals[0]?.aborted).toBe(false);

      const bundleAssertion = expect(bundleReq).rejects.toMatchObject({
        status: 408,
        detail: "Tiempo de espera agotado al contactar el Control Plane.",
      });
      await vi.advanceTimersByTimeAsync(2_000);
      await bundleAssertion;
      expect(signals[0]?.aborted).toBe(true);

      // 2. registerToolBundle must also survive 15s and abort strictly at 180s
      let toolSettled = false;
      const toolReq = hostGridApi.registerToolBundle({
        tool_name: "lynis",
        version: "3.1.4",
        arch: "noarch",
        file: new File(["gz"], "lynis.tar.gz"),
      });
      toolReq.then(
        () => {
          toolSettled = true;
        },
        () => {
          toolSettled = true;
        }
      );

      await vi.advanceTimersByTimeAsync(DEFAULT_TIMEOUT_MS + 1_000);
      expect(toolSettled).toBe(false);
      expect(signals[1]?.aborted).toBe(false);

      await vi.advanceTimersByTimeAsync(UPLOAD_TIMEOUT_MS - DEFAULT_TIMEOUT_MS - 2_000);
      expect(toolSettled).toBe(false);

      const toolAssertion = expect(toolReq).rejects.toMatchObject({
        status: 408,
        detail: "Tiempo de espera agotado al contactar el Control Plane.",
      });
      await vi.advanceTimersByTimeAsync(2_000);
      await toolAssertion;
      expect(signals[1]?.aborted).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it("covers all REST endpoints with exact URLs, HTTP methods, headers, bodies, and createIdempotencyKey fallbacks", async () => {
    // Verify createIdempotencyKey fallback when crypto.randomUUID is unavailable
    const origCrypto = globalThis.crypto;
    const mockGetRandom = vi.fn((arr: Uint8Array) => {
      arr.fill(0xab);
      return arr;
    });
    Object.defineProperty(globalThis, "crypto", {
      configurable: true,
      value: { getRandomValues: mockGetRandom },
    });
    try {
      const fallbackUuid = createIdempotencyKey();
      expect(mockGetRandom).toHaveBeenCalledTimes(1);
      expect(fallbackUuid).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);

      Object.defineProperty(globalThis, "crypto", { configurable: true, value: {} });
      expect(createIdempotencyKey()).toBe("00000000-0000-4000-8000-000000000000");
    } finally {
      Object.defineProperty(globalThis, "crypto", { configurable: true, value: origCrypto });
    }

    setStoredToken("tok-all");
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/download")) {
        return new Response("tar-bytes", { status: 200 });
      }
      return mockResponse({ items: [], total: 0, limit: 25, offset: 0 }, 200);
    });
    const lastCall = () => {
      const entry = fetchSpy.mock.calls.at(-1);
      return { url: String(entry?.[0] ?? ""), init: entry?.[1] };
    };

    await hostGridApi.getHost("h/1");
    expect(lastCall().url).toBe("/api/v1/hosts/h%2F1");

    await hostGridApi.listHosts();
    expect(lastCall().url).toBe("/api/v1/hosts?limit=100");
    await hostGridApi.listHosts({ repo_access_ok: "invalid" }, { limit: 10, offset: 0 });
    expect(lastCall().url).toBe("/api/v1/hosts?limit=10");
    await hostGridApi.listHosts({ repo_access_ok: "false" }, { limit: 10, offset: 20 });
    expect(lastCall().url).toBe("/api/v1/hosts?limit=10&offset=20&repo_access_ok=false");

    await hostGridApi.listHostSnapshots("h1");
    expect(lastCall().url).toBe("/api/v1/hosts/h1/snapshots?limit=50");
    await hostGridApi.listHostSnapshots("h1", 25, 10);
    expect(lastCall().url).toBe("/api/v1/hosts/h1/snapshots?limit=25&offset=10");

    await hostGridApi.listSnapshotFindings("s1");
    expect(lastCall().url).toBe("/api/v1/snapshots/s1/findings?limit=100");
    await hostGridApi.listSnapshotFindings("s1", "high", "cve", 25, 5);
    expect(lastCall().url).toBe("/api/v1/snapshots/s1/findings?limit=25&offset=5&severity=high&category=cve");

    await hostGridApi.listHostPackages("h1");
    expect(lastCall().url).toBe("/api/v1/hosts/h1/packages?limit=100");
    await hostGridApi.listHostPackages("h1", "openssl", 25, 5);
    expect(lastCall().url).toBe("/api/v1/hosts/h1/packages?limit=25&offset=5&search=openssl");

    await hostGridApi.getSnapshotDrift("s1");
    expect(lastCall().url).toBe("/api/v1/snapshots/s1/drift");

    await hostGridApi.searchCves("CVE-2026-1");
    expect(lastCall().url).toBe("/api/v1/cves/search?q=CVE-2026-1");

    await hostGridApi.exportHostReport("h1", "sarif");
    expect(lastCall().url).toBe("/api/v1/reports/hosts/h1?format=sarif");

    await hostGridApi.importBundle(new File(["bin"], "snap.bundle"));
    expect(lastCall().url).toBe("/api/v1/snapshots/import-bundle");
    expect(lastCall().init?.method).toBe("POST");
    expect(lastCall().init?.body).toBeInstanceOf(FormData);

    await hostGridApi.importAgentless('{"hostname":"leg"}');
    expect(lastCall().url).toBe("/api/v1/snapshots/import-agentless");
    expect(lastCall().init?.method).toBe("POST");
    expect(lastCall().init?.body).toBe('{"hostname":"leg"}');

    await hostGridApi.importCveFeed({ feed_format: "osv", payload: "{}", rescan_fleet: true });
    expect(lastCall().url).toBe("/api/v1/cves/import-feed");
    expect(lastCall().init?.method).toBe("POST");

    await hostGridApi.rescanFleetCves();
    expect(lastCall().url).toBe("/api/v1/cves/rescan-fleet");
    expect(lastCall().init?.method).toBe("POST");

    await hostGridApi.rescanFleetCvesAsync();
    expect(lastCall().url).toBe("/api/v1/cves/rescan-fleet?async_mode=true");
    expect(lastCall().init?.method).toBe("POST");

    await hostGridApi.listAuditLogs();
    expect(lastCall().url).toBe("/api/v1/audit/logs?limit=50");
    await hostGridApi.listAuditLogs(25, 5);
    expect(lastCall().url).toBe("/api/v1/audit/logs?limit=25&offset=5");

    await hostGridApi.verifyWormAudit();
    expect(lastCall().url).toBe("/api/v1/audit/verify");

    await hostGridApi.listPatchPlans();
    expect(lastCall().url).toBe("/api/v1/patching/plans?limit=50");
    await hostGridApi.listPatchPlans("APPROVED", 25, 5);
    expect(lastCall().url).toBe("/api/v1/patching/plans?limit=25&offset=5&status=APPROVED");

    const planPayload = {
      title: "P1",
      target_host_ids: ["h1"],
      packages: ["openssl"],
      canary_percent: 10,
      max_wave_percent: 50,
      safe_mode_enabled: true,
      max_failed_hosts: 0,
      rollback_on_unreachable: true,
    };
    await hostGridApi.createPatchPlan(planPayload);
    expect(lastCall().url).toBe("/api/v1/patching/plans");
    expect(lastCall().init?.method).toBe("POST");
    expect((lastCall().init?.headers as Headers).get("Idempotency-Key")).toMatch(/^[0-9a-f-]{36}$/i);

    await hostGridApi.createPatchPlan(planPayload, "idem-fixed-1");
    expect((lastCall().init?.headers as Headers).get("Idempotency-Key")).toBe("idem-fixed-1");

    await hostGridApi.submitPatchDryRun("p1", [
      { host_id: "h1", succeeded: true, repo_verified: true, planned_changes_count: 1 },
    ]);
    expect(lastCall().url).toBe("/api/v1/patching/plans/p1/dry-run");
    expect(lastCall().init?.method).toBe("POST");

    await hostGridApi.decidePatchPlan("p1", "approved", "ok", "123456");
    expect(lastCall().url).toBe("/api/v1/patching/plans/p1/decision");
    expect((lastCall().init?.headers as Headers).get("X-HostGrid-StepUp-Code")).toBe("123456");

    await hostGridApi.startCanaryExecution("p1", "654321");
    expect(lastCall().url).toBe("/api/v1/patching/plans/p1/execute");
    expect((lastCall().init?.headers as Headers).get("X-HostGrid-StepUp-Code")).toBe("654321");

    await hostGridApi.reportWaveHealth("p1", {
      wave_number: 1,
      healthy_hosts: 1,
      failed_hosts: 0,
      unreachable_hosts: 0,
    });
    expect(lastCall().url).toBe("/api/v1/patching/plans/p1/wave-report");
    expect(lastCall().init?.method).toBe("POST");

    await hostGridApi.listUsers();
    expect(lastCall().url).toBe("/api/v1/users?limit=50&offset=0");
    await hostGridApi.listUsers(25, 5);
    expect(lastCall().url).toBe("/api/v1/users?limit=25&offset=5");

    await hostGridApi.createUser({
      username: "u1",
      email: "u1@example.local",
      password: "PasswordLongEnough15!", // qa-secret-fixture-ok
      role: "viewer",
    });
    expect(lastCall().url).toBe("/api/v1/users");
    expect(lastCall().init?.method).toBe("POST");

    await hostGridApi.updateUser("u1", { role: "operator" });
    expect(lastCall().url).toBe("/api/v1/users/u1");
    expect(lastCall().init?.method).toBe("PATCH");

    await hostGridApi.resetUserPassword("u1", "NewPasswordLongEnough15!");
    expect(lastCall().url).toBe("/api/v1/users/u1/reset-password");
    expect(lastCall().init?.method).toBe("POST");

    await hostGridApi.resetUserMfa("u1");
    expect(lastCall().url).toBe("/api/v1/users/u1/reset-mfa");
    expect(lastCall().init?.method).toBe("POST");

    await hostGridApi.getVaultStatus();
    expect(lastCall().url).toBe("/api/v1/vault/status");

    await hostGridApi.listAlertWebhooks();
    expect(lastCall().url).toBe("/api/v1/alerts/webhooks?limit=50&offset=0");

    await hostGridApi.createAlertWebhook({
      name: "SOC",
      target_url: "https://siem.example.com/hook",
      secret: "0123456789abcdef", // qa-secret-fixture-ok
      events: ["cve.critical_exposed"],
      is_active: true,
    });
    expect(lastCall().url).toBe("/api/v1/alerts/webhooks");
    expect(lastCall().init?.method).toBe("POST");

    await hostGridApi.deleteAlertWebhook("wh-1");
    expect(lastCall().url).toBe("/api/v1/alerts/webhooks/wh-1");
    expect(lastCall().init?.method).toBe("DELETE");

    await hostGridApi.testAlertWebhook("wh-1");
    expect(lastCall().url).toBe("/api/v1/alerts/webhooks/wh-1/test");
    expect(lastCall().init?.method).toBe("POST");

    await hostGridApi.listAlertDeliveries();
    expect(lastCall().url).toBe("/api/v1/alerts/deliveries?limit=50&offset=0");
    await hostGridApi.listAlertDeliveries(25, 10);
    expect(lastCall().url).toBe("/api/v1/alerts/deliveries?limit=25&offset=10");

    await hostGridApi.pruneExpiredAuthArtifacts();
    expect(lastCall().url).toBe("/api/v1/ops/maintenance/prune");
    await hostGridApi.pruneExpiredAuthArtifacts(true);
    expect(lastCall().url).toBe("/api/v1/ops/maintenance/prune?dry_run=true");

    await hostGridApi.listOpsJobs();
    expect(lastCall().url).toBe("/api/v1/ops/jobs?limit=25&offset=0");
    await hostGridApi.listOpsJobs(10, 5);
    expect(lastCall().url).toBe("/api/v1/ops/jobs?limit=10&offset=5");

    await hostGridApi.getOpsJob("job-1");
    expect(lastCall().url).toBe("/api/v1/ops/jobs/job-1");

    await hostGridApi.revokeHostCredential("h1", "retired");
    expect(lastCall().url).toBe("/api/v1/hosts/h1/revoke-credential");
    expect(lastCall().init?.method).toBe("POST");

    await hostGridApi.listEnrollmentTokens();
    expect(lastCall().url).toBe("/api/v1/enrollments/tokens?limit=50&offset=0");

    await hostGridApi.createEnrollmentToken({ label: "n1", environment: "prod", ttl_minutes: 60 });
    expect(lastCall().url).toBe("/api/v1/enrollments/tokens");
    expect(lastCall().init?.method).toBe("POST");

    await hostGridApi.listToolBundles();
    expect(lastCall().url).toBe("/api/v1/bundles?limit=50&offset=0");

    const dlNoSha = await hostGridApi.downloadToolBundle("lynis", "3.1.4");
    expect(lastCall().url).toBe("/api/v1/bundles/lynis/3.1.4/download");
    expect(dlNoSha.sha256).toBeNull();

    await hostGridApi.registerToolBundle({
      tool_name: "lynis",
      version: "3.1.4",
      arch: "noarch",
      file: new File(["gz"], "lynis.tar.gz"),
      signature_b64: "  c2ln  ",
    });
    expect(lastCall().url).toBe("/api/v1/bundles/register");
    expect((lastCall().init?.body as FormData).get("signature_b64")).toBe("c2ln");

    await hostGridApi.registerToolBundle({
      tool_name: "lynis",
      version: "3.1.5",
      arch: "amd64",
      file: new File(["gz"], "lynis.tar.gz"),
      signature_b64: "   ",
    });
    expect((lastCall().init?.body as FormData).has("signature_b64")).toBe(false);

    await hostGridApi.listEolCatalog();
    expect(lastCall().url).toBe("/api/v1/eol?limit=100");
    await hostGridApi.listEolCatalog("  Debian ", 50, 25);
    expect(lastCall().url).toBe("/api/v1/eol?limit=50&offset=25&os_family=debian");

    await hostGridApi.importEolCatalog({ entries: [], reevaluate_fleet: false });
    expect(lastCall().url).toBe("/api/v1/eol/import");
    expect(lastCall().init?.method).toBe("POST");

    await hostGridApi.reevaluateFleetEol();
    expect(lastCall().url).toBe("/api/v1/eol/reevaluate-fleet");
    expect(lastCall().init?.method).toBe("POST");

    await hostGridApi.enrollMfa(" 999888 ");
    expect(lastCall().url).toBe("/api/v1/auth/mfa/enroll");
    expect((lastCall().init?.headers as Headers).get("X-HostGrid-StepUp-Code")).toBe("999888");

    await hostGridApi.confirmMfa("123456");
    expect(lastCall().url).toBe("/api/v1/auth/mfa/confirm");
    expect(lastCall().init?.body).toBe(JSON.stringify({ code: "123456" }));

    await hostGridApi.disableMfa("valid-pass-15-chars!", "123456");
    expect(lastCall().url).toBe("/api/v1/auth/mfa/disable");
    expect(lastCall().init?.body).toBe(
      JSON.stringify({ current_password: "valid-pass-15-chars!", code: "123456" }) // qa-secret-fixture-ok
    );
  });

  it("does not trigger auto-logout when POST /api/v1/auth/mfa/disable returns 401 on wrong password/OTP", async () => {
    setStoredToken("active-session-token");
    const listener = vi.fn();
    registerUnauthorizedHandler(listener);
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      mockResponse({ detail: "Invalid MFA verification code." }, 401)
    );

    await expect(hostGridApi.disableMfa("wrong-pass-15-chars!", "000000")).rejects.toMatchObject({
      status: 401,
    });
    expect(listener).not.toHaveBeenCalled();
    expect(getStoredToken()).toBe("active-session-token");
  });

  it("forwards AbortSignal across read endpoints so superseded requests cancel cleanly", async () => {
    const controller = new AbortController();
    controller.abort();
    vi.spyOn(globalThis, "fetch").mockImplementation((_url, init) => {
      if (init?.signal?.aborted) {
        return Promise.reject(new DOMException("Aborted", "AbortError"));
      }
      return Promise.resolve(mockResponse({}, 200));
    });

    await expect(hostGridApi.getHost("h1", controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.listHostSnapshots("h1", 50, 0, controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(
      hostGridApi.listSnapshotFindings("s1", undefined, undefined, 25, 0, controller.signal)
    ).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.getSnapshotDrift("s1", controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.getOpsMetrics(controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.listAlertDeliveries(25, 0, controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.listOpsJobs(10, 0, controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.getOpsJob("j1", controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.searchCves("openssl", controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.listEolCatalog("debian", 25, 0, controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(
      hostGridApi.listAlertWebhooks(100, 0, { signal: controller.signal })
    ).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.listPatchPlans(undefined, 25, 0, controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.getPatchPlan("p1", controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.listAuditLogs(25, 0, controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.listUsers(25, 0, controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.getVaultStatus(controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.listEnrollmentTokens(25, 0, controller.signal)).rejects.toThrow(/Aborted/i);
    await expect(hostGridApi.listToolBundles(25, 0, controller.signal)).rejects.toThrow(/Aborted/i);
  });
});
