// SPDX-License-Identifier: GPL-3.0-only

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  createIdempotencyKey,
  getStoredToken,
  hostGridApi,
  registerUnauthorizedHandler,
  setStoredToken,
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
    vi.spyOn(globalThis, "fetch").mockResolvedValue(mockResponse({ title: "Unauthorized" }, 401));

    await expect(hostGridApi.login("u", "p")).rejects.toBeInstanceOf(ApiError);
    expect(onUnauthorized).not.toHaveBeenCalled();

    await expect(hostGridApi.me()).rejects.toBeInstanceOf(ApiError);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });
});
