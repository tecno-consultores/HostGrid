// SPDX-License-Identifier: GPL-3.0-only

import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { PaginationBar } from "../PaginationBar";

describe("PaginationBar", () => {
  it("disables Anterior on first page, advances on Siguiente, and handles empty state", async () => {
    const onPage = vi.fn();
    const user = userEvent.setup();
    const { rerender } = render(
      <PaginationBar label="hosts" total={60} limit={25} offset={0} onPageChange={onPage} />
    );

    expect(screen.getByText(/Mostrando 1–25 de 60 · Página 1 de 3/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Anterior" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    expect(onPage).toHaveBeenCalledWith(25);

    rerender(
      <PaginationBar label="hosts" total={60} limit={25} offset={50} onPageChange={onPage} />
    );
    expect(screen.getByText(/Mostrando 51–60 de 60 · Página 3 de 3/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Siguiente" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Anterior" }));
    expect(onPage).toHaveBeenCalledWith(25);

    rerender(
      <PaginationBar label="hosts" total={0} limit={25} offset={0} onPageChange={onPage} />
    );
    expect(screen.getByText(/Mostrando 0–0 de 0 · Página 1 de 1/i)).toBeInTheDocument();
  });
});
