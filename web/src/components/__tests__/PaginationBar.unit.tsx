// SPDX-License-Identifier: GPL-3.0-only

import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { PaginationBar } from "../PaginationBar";

describe("PaginationBar", () => {
  it("disables Anterior on first page, advances on Siguiente, clamps offsets, and handles empty/disabled/zero-limit states", async () => {
    const onPage = vi.fn();
    const user = userEvent.setup();
    const { rerender } = render(
      <PaginationBar label="hosts" total={60} limit={25} offset={0} onPageChange={onPage} />
    );

    expect(screen.getByRole("navigation", { name: "Paginación de hosts" })).toBeInTheDocument();
    expect(screen.getByText("Mostrando 1–25 de 60 · Página 1 de 3")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Anterior" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Siguiente" })).not.toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    expect(onPage).toHaveBeenCalledWith(25);

    // Partial offset < limit clamps previous page to 0
    rerender(
      <PaginationBar label="hosts" total={60} limit={25} offset={10} onPageChange={onPage} />
    );
    expect(screen.getByText("Mostrando 11–35 de 60 · Página 1 de 3")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Anterior" }));
    expect(onPage).toHaveBeenLastCalledWith(0);

    // Last page disables Siguiente and navigates back by safeLimit
    rerender(
      <PaginationBar label="hosts" total={60} limit={25} offset={50} onPageChange={onPage} />
    );
    expect(screen.getByText("Mostrando 51–60 de 60 · Página 3 de 3")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Siguiente" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Anterior" }));
    expect(onPage).toHaveBeenLastCalledWith(25);

    // Disabled prop disables both controls even on a middle page
    rerender(
      <PaginationBar label="hosts" total={60} limit={25} offset={25} disabled={true} onPageChange={onPage} />
    );
    expect(screen.getByRole("button", { name: "Anterior" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Siguiente" })).toBeDisabled();

    // Non-positive limit clamps safeLimit to 1 and total=0 renders 0–0
    rerender(
      <PaginationBar label="hosts" total={3} limit={0} offset={5} onPageChange={onPage} />
    );
    expect(screen.getByText("Mostrando 3–3 de 3 · Página 3 de 3")).toBeInTheDocument();

    rerender(
      <PaginationBar label="hosts" total={0} limit={25} offset={0} onPageChange={onPage} />
    );
    expect(screen.getByText("Mostrando 0–0 de 0 · Página 1 de 1")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Anterior" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Siguiente" })).toBeDisabled();
  });
});
