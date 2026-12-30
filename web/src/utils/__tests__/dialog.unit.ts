// SPDX-License-Identifier: GPL-3.0-only

import { describe, expect, it, vi } from "vitest";
import { closeModalDialog, openModalDialog, triggerFileDownload } from "../dialog";

describe("dialog and file download utilities", () => {
  it("handles null dialogs safely", () => {
    expect(() => openModalDialog(null)).not.toThrow();
    expect(() => closeModalDialog(null)).not.toThrow();
  });

  it("uses native showModal/close when available and falls back to open attribute when absent", () => {
    const nativeDialog = document.createElement("dialog");
    const showModalSpy = vi.fn(() => {
      nativeDialog.setAttribute("open", "");
    });
    const closeSpy = vi.fn(() => {
      nativeDialog.removeAttribute("open");
    });
    Object.defineProperty(nativeDialog, "showModal", { value: showModalSpy, configurable: true });
    Object.defineProperty(nativeDialog, "close", { value: closeSpy, configurable: true });

    openModalDialog(nativeDialog);
    expect(showModalSpy).toHaveBeenCalledTimes(1);
    // Calling openModalDialog again when already open is a no-op
    openModalDialog(nativeDialog);
    expect(showModalSpy).toHaveBeenCalledTimes(1);

    closeModalDialog(nativeDialog);
    expect(closeSpy).toHaveBeenCalledTimes(1);
    // Closing an already closed native dialog should not invoke close() again
    closeModalDialog(nativeDialog);
    expect(closeSpy).toHaveBeenCalledTimes(1);

    // Fallback when showModal/close are missing
    const fallbackDialog = document.createElement("dialog");
    Object.defineProperty(fallbackDialog, "showModal", { value: undefined, configurable: true });
    Object.defineProperty(fallbackDialog, "close", { value: undefined, configurable: true });

    openModalDialog(fallbackDialog);
    expect(fallbackDialog.hasAttribute("open")).toBe(true);
    expect(fallbackDialog.getAttribute("open")).toBe("");
    closeModalDialog(fallbackDialog);
    expect(fallbackDialog.hasAttribute("open")).toBe(false);
  });

  it("places focus on [data-autofocus], falls back to first focusable control, or focuses dialog with tabIndex=-1", () => {
    const autoDialog = document.createElement("dialog");
    const firstInput = document.createElement("input");
    const cancelBtn = document.createElement("button");
    cancelBtn.setAttribute("data-autofocus", "");
    autoDialog.append(firstInput, cancelBtn);
    document.body.appendChild(autoDialog);

    const firstFocusDialog = document.createElement("dialog");
    const disabledBtn = document.createElement("button");
    disabledBtn.disabled = true;
    const enabledBtn = document.createElement("button");
    firstFocusDialog.append(disabledBtn, enabledBtn);
    document.body.appendChild(firstFocusDialog);

    const emptyDialog = document.createElement("dialog");
    const text = document.createElement("p");
    text.textContent = "Solo texto";
    emptyDialog.append(text);
    document.body.appendChild(emptyDialog);

    try {
      openModalDialog(autoDialog);
      expect(document.activeElement).toBe(cancelBtn);

      openModalDialog(firstFocusDialog);
      expect(document.activeElement).toBe(enabledBtn);

      openModalDialog(emptyDialog);
      expect(emptyDialog.tabIndex).toBe(-1);
      expect(document.activeElement).toBe(emptyDialog);
    } finally {
      autoDialog.remove();
      firstFocusDialog.remove();
      emptyDialog.remove();
    }
  });

  it("creates and revokes object URLs for both string and Blob downloads", () => {
    const origCreate = URL.createObjectURL;
    const origRevoke = URL.revokeObjectURL;
    const createSpy = vi.fn().mockReturnValue("blob:hostgrid-test");
    const revokeSpy = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { value: createSpy, configurable: true, writable: true });
    Object.defineProperty(URL, "revokeObjectURL", { value: revokeSpy, configurable: true, writable: true });
    const createdLinks: HTMLAnchorElement[] = [];
    const origCreateEl = document.createElement.bind(document);
    const createElSpy = vi.spyOn(document, "createElement").mockImplementation((tag: string) => {
      const el = origCreateEl(tag);
      if (tag === "a") createdLinks.push(el as HTMLAnchorElement);
      return el;
    });
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);

    try {
      const rawBlob = new Blob(["bin"], { type: "application/gzip" });
      triggerFileDownload("hello", "text/plain", "hello.txt");
      triggerFileDownload(rawBlob, "application/gzip", "bundle.tar.gz");
      expect(createSpy).toHaveBeenCalledTimes(2);
      const firstBlob = createSpy.mock.calls[0]?.[0] as Blob;
      expect(firstBlob).toBeInstanceOf(Blob);
      expect(firstBlob.type).toBe("text/plain");
      expect(createSpy.mock.calls[1]?.[0]).toBe(rawBlob);
      expect(createdLinks[0]?.download).toBe("hello.txt");
      expect(createdLinks[0]?.href).toBe("blob:hostgrid-test");
      expect(createdLinks[1]?.download).toBe("bundle.tar.gz");
      expect(clickSpy).toHaveBeenCalledTimes(2);
      expect(revokeSpy).toHaveBeenNthCalledWith(1, "blob:hostgrid-test");
      expect(revokeSpy).toHaveBeenNthCalledWith(2, "blob:hostgrid-test");
    } finally {
      Object.defineProperty(URL, "createObjectURL", { value: origCreate, configurable: true, writable: true });
      Object.defineProperty(URL, "revokeObjectURL", { value: origRevoke, configurable: true, writable: true });
      createElSpy.mockRestore();
      clickSpy.mockRestore();
    }
  });
});
