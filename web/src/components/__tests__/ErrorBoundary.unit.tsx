// SPDX-License-Identifier: GPL-3.0-only

import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ErrorBoundary } from "../ErrorBoundary";

function Boom({ shouldThrow }: { readonly shouldThrow: boolean }) {
  if (shouldThrow) {
    throw new Error("Explosión controlada de prueba");
  }
  return <p>Contenido sano</p>;
}

describe("ErrorBoundary", () => {
  it("renders children when no error occurs", () => {
    render(
      <ErrorBoundary>
        <Boom shouldThrow={false} />
      </ErrorBoundary>
    );
    expect(screen.getByText("Contenido sano")).toBeInTheDocument();
  });

  it("catches render errors and displays accessible recovery alert", () => {
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const reloadSpy = vi.fn();
    Object.defineProperty(window, "location", {
      value: { ...window.location, reload: reloadSpy },
      configurable: true,
    });
    render(
      <ErrorBoundary>
        <Boom shouldThrow={true} />
      </ErrorBoundary>
    );
    expect(screen.getByRole("alert")).toBeInTheDocument();
    expect(screen.getByText(/Error inesperado en la consola HostGrid/i)).toBeInTheDocument();
    expect(screen.getByText(/Explosión controlada de prueba/i)).toBeInTheDocument();
    screen.getByRole("button", { name: /Recargar consola/i }).click();
    expect(reloadSpy).toHaveBeenCalledTimes(1);
    expect(ErrorBoundary.getDerivedStateFromError(new Error(""))).toMatchObject({
      hasError: true,
      message: "Error inesperado en la interfaz.",
    });
    consoleSpy.mockRestore();
  });
});
