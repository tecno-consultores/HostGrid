// SPDX-License-Identifier: GPL-3.0-only

import { describe, expect, it, vi } from "vitest";
import { IDLE_TIMEOUT_MS, PRIVILEGED_IDLE_TIMEOUT_MS, resolveIdleTimeoutMs } from "../context/AuthContext";

describe("REQ-007 main entrypoint & STIG privileged idle policy", () => {
  it("enforces 10m privileged idle timeout for admin/approver and 15m for standard roles", () => {
    expect(resolveIdleTimeoutMs("admin")).toBe(PRIVILEGED_IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs("approver")).toBe(PRIVILEGED_IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs("operator")).toBe(IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs("viewer")).toBe(IDLE_TIMEOUT_MS);
    expect(resolveIdleTimeoutMs(undefined)).toBe(IDLE_TIMEOUT_MS);
  });

  it("mounts React root cleanly in main.tsx and throws when #root is missing", async () => {
    document.body.innerHTML = '<div id="root"></div>';
    vi.resetModules();
    await expect(import("../main")).resolves.toBeDefined();

    document.body.innerHTML = "";
    vi.resetModules();
    await expect(import("../main")).rejects.toThrow(/Root mount element #root not found/);
  });
});
