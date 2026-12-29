// SPDX-License-Identifier: GPL-3.0-only

import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CopyActionButton } from "../CopyActionButton";

describe("CopyActionButton", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it("copies text, deduplicates repeated announcements with NBSP, resets after 2000ms, handles clipboard errors, and cleans up timers", async () => {
    vi.useFakeTimers();
    const clearTimeoutSpy = vi.spyOn(window, "clearTimeout");
    const writeSpy = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: writeSpy },
    });
    const { unmount } = render(<CopyActionButton value="secret-token" label="Copiar token" />);

    const btn = screen.getByRole("button", { name: "Copiar token" });
    const status = screen.getByRole("status");

    // 1st copy -> Copiado, data-copied set
    await act(async () => {
      fireEvent.click(btn);
      await Promise.resolve();
    });
    expect(writeSpy).toHaveBeenCalledWith("secret-token");
    expect(btn).toHaveAttribute("data-copied", "");
    expect(btn).not.toHaveAttribute("data-failed");
    const firstMsg = status.textContent ?? "";
    expect(firstMsg).toContain("Copiado");
    expect(status.className).toContain("text-emerald-300");

    // 2nd rapid copy before timeout -> clears previous timer and alters text with NBSP so AT re-announces
    await act(async () => {
      fireEvent.click(btn);
      await Promise.resolve();
    });
    expect(clearTimeoutSpy).toHaveBeenCalled();
    expect(status.textContent).not.toBe(firstMsg);
    expect(status.textContent).toContain("Copiado");

    // Advance 1900ms: still copied; advance 200ms past 2000ms: resets to idle
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1900);
    });
    expect(btn).toHaveAttribute("data-copied", "");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(200);
    });
    expect(btn).not.toHaveAttribute("data-copied");
    expect(status.textContent).toBe("");

    // Rejection sets data-failed and red error tip
    writeSpy.mockRejectedValueOnce(new Error("denied"));
    await act(async () => {
      fireEvent.click(btn);
      await Promise.resolve();
    });
    expect(btn).toHaveAttribute("data-failed", "");
    expect(status.textContent).toContain("Error al copiar");
    expect(status.className).toContain("text-red-300");

    // Unmount clears active reset timer
    clearTimeoutSpy.mockClear();
    unmount();
    expect(clearTimeoutSpy).toHaveBeenCalledTimes(1);
  });

  it("reports Error al copiar cleanly when navigator.clipboard is unavailable", async () => {
    const origClipboard = Object.getOwnPropertyDescriptor(navigator, "clipboard");
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: undefined });
    try {
      render(<CopyActionButton value="abc" label="Copiar sin portapapeles" />);
      await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: "Copiar sin portapapeles" }));
        await Promise.resolve();
      });
      expect(screen.getByRole("status")).toHaveTextContent(/Error al copiar/);
    } finally {
      if (origClipboard) {
        Object.defineProperty(navigator, "clipboard", origClipboard);
      }
    }
  });
});
