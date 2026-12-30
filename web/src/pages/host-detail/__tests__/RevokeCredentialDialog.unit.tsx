// SPDX-License-Identifier: GPL-3.0-only

import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { RevokeCredentialDialog } from "../RevokeCredentialDialog";

describe("RevokeCredentialDialog", () => {
  it("renders hostname, error alert, revoking state, and dispatches change, close, and submit callbacks", () => {
    const onChangeRationale = vi.fn();
    const onClose = vi.fn();
    const onSubmit = vi.fn((e: { preventDefault: () => void }) => e.preventDefault());
    const dialogRef = { current: null as HTMLDialogElement | null };

    const { rerender } = render(
      <RevokeCredentialDialog
        dialogRef={dialogRef}
        hostname="srv-dmz-01"
        rationale="Nodo retirado"
        revoking={false}
        error={null}
        onChangeRationale={onChangeRationale}
        onClose={onClose}
        onSubmit={onSubmit}
      />
    );

    expect(screen.getByText("Revocar credencial del agente en srv-dmz-01")).toBeInTheDocument();
    expect(document.querySelector("dialog h2#revoke-cred-title")).not.toBeNull();
    expect(document.querySelector("dialog h1")).toBeNull();
    expect(screen.queryByRole("alert", { hidden: true })).not.toBeInTheDocument();

    const input = screen.getByLabelText(/Justificación para bitácora WORM/i);
    expect(input).toHaveValue("Nodo retirado");
    fireEvent.change(input, { target: { value: "Clave rotada" } });
    expect(onChangeRationale).toHaveBeenCalledWith("Clave rotada");

    const cancelBtn = screen.getByRole("button", { name: "Cancelar", hidden: true });
    expect(cancelBtn).toHaveAttribute("data-autofocus");
    fireEvent.click(cancelBtn);
    expect(onClose).toHaveBeenCalledTimes(1);

    const dialogEl = document.querySelector("dialog")!;
    fireEvent(dialogEl, new Event("close"));
    expect(onClose).toHaveBeenCalledTimes(2);

    const submitBtn = screen.getByRole("button", { name: "Confirmar revocación", hidden: true });
    expect(submitBtn).not.toBeDisabled();
    fireEvent.submit(submitBtn.closest("form")!);
    expect(onSubmit).toHaveBeenCalledTimes(1);

    rerender(
      <RevokeCredentialDialog
        dialogRef={dialogRef}
        hostname="srv-dmz-01"
        rationale="Clave rotada"
        revoking={true}
        error="Token ya revocado"
        onChangeRationale={onChangeRationale}
        onClose={onClose}
        onSubmit={onSubmit}
      />
    );

    expect(screen.getByRole("alert", { hidden: true })).toHaveTextContent("Token ya revocado");
    const busyBtn = screen.getByRole("button", { name: "Revocando...", hidden: true });
    expect(busyBtn).toBeDisabled();
  });
});
