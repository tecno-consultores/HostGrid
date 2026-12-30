// SPDX-License-Identifier: GPL-3.0-only

import { act } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import {
  computeRefreshDelayMs,
  computeRefreshRetryDelayMs,
  IDLE_TIMEOUT_MS,
  PRIVILEGED_IDLE_TIMEOUT_MS,
  REFRESH_BEFORE_EXPIRY_MS,
  REFRESH_RETRY_BASE_MS,
  REFRESH_RETRY_MAX_MS,
  resolveIdleTimeoutMs,
} from "../context/AuthContext";

describe("REQ-007 main entrypoint & STIG privileged idle policy", () => {
  it("enforces exact STIG idle and sliding-refresh millisecond constants and helpers", () => {
    expect(IDLE_TIMEOUT_MS).toBe(900_000);
    expect(PRIVILEGED_IDLE_TIMEOUT_MS).toBe(600_000);
    expect(REFRESH_BEFORE_EXPIRY_MS).toBe(180_000);
    expect(REFRESH_RETRY_BASE_MS).toBe(15_000);
    expect(REFRESH_RETRY_MAX_MS).toBe(60_000);

    expect(resolveIdleTimeoutMs("admin")).toBe(PRIVILEGED_IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs("approver")).toBe(PRIVILEGED_IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs("operator")).toBe(IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs("viewer")).toBe(IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs(undefined)).toBe(IDLE_TIMEOUT_MS);

    expect(computeRefreshDelayMs(null)).toBe(600_000);
    expect(computeRefreshDelayMs("not-a-date")).toBe(600_000);
    expect(computeRefreshDelayMs(new Date(Date.now() + 10_000).toISOString())).toBe(30_000);
    expect(computeRefreshRetryDelayMs(1)).toBe(15_000);
    expect(computeRefreshRetryDelayMs(2)).toBe(30_000);
    expect(computeRefreshRetryDelayMs(5)).toBe(60_000);
  });

  it("mounts React root cleanly in main.tsx and throws when #root is missing", async () => {
    document.body.innerHTML = '<div id="root"></div>';
    vi.resetModules();
    await act(async () => {
      await expect(import("../main")).resolves.toBeDefined();
    });
    expect(document.getElementById("root")?.childElementCount ?? 0).toBeGreaterThan(0);

    document.body.innerHTML = "";
    vi.resetModules();
    await expect(import("../main")).rejects.toThrow(/Root mount element #root not found/);
  });
});
