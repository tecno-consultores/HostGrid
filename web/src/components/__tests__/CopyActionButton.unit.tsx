// SPDX-License-Identifier: GPL-3.0-only

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CopyActionButton } from "../CopyActionButton";

describe("CopyActionButton", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("copies text and announces Copiado, and reports Error al copiar when clipboard fails", async () => {
    const user = userEvent.setup();
    const writeSpy = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue(undefined);
    render(<CopyActionButton value="secret-token" label="Copiar token" />);

    await user.click(screen.getByRole("button", { name: "Copiar token" }));
    await waitFor(() => expect(writeSpy).toHaveBeenCalledWith("secret-token"));
    expect(screen.getByRole("status")).toHaveTextContent(/Copiado/);

    writeSpy.mockRejectedValueOnce(new Error("denied"));
    await user.click(screen.getByRole("button", { name: "Copiar token" }));
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent(/Error al copiar/));
  });
});
