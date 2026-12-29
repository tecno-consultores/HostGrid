// SPDX-License-Identifier: GPL-3.0-only

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, hostGridApi } from "../../../api/client";
import type { VaultStatusResponse } from "../../../types/api";
import { VaultSection } from "../VaultSection";

const BASE_STATUS: VaultStatusResponse = {
  active_kid: "k2",
  keyring_kids: ["k1", "k2"],
  key_source: "keyring",
  protected_secrets_count: 5,
  needs_rotation_count: 2,
};

describe("VaultSection", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("rotates secrets without MFA step-up when mfaEnabled=false, refreshes status, and handles generic errors", async () => {
    const user = userEvent.setup();
    const onStatusChange = vi.fn();
    const updatedStatus: VaultStatusResponse = { ...BASE_STATUS, needs_rotation_count: 0 };
    const rotateSpy = vi
      .spyOn(hostGridApi, "rotateVaultSecrets")
      .mockResolvedValueOnce({ active_kid: "k2", rotated_count: 2, already_current_count: 3 })
      .mockRejectedValueOnce(new Error("network down"));
    const statusSpy = vi.spyOn(hostGridApi, "getVaultStatus").mockResolvedValueOnce(updatedStatus);

    render(
      <VaultSection
        vaultStatus={{ ...BASE_STATUS, keyring_kids: undefined as unknown as readonly string[] }}
        mfaEnabled={false}
        onStatusChange={onStatusChange}
      />
    );

    expect(screen.getByText(/kid=k2/i)).toBeInTheDocument();
    expect(screen.queryByLabelText(/Código Step-Up MFA/i)).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Rotar secretos al kid activo/i }));
    expect(rotateSpy).toHaveBeenCalledWith(undefined);
    expect(await screen.findByRole("status")).toHaveTextContent(
      /Rotación Vault \(k2\): 2 re-cifrados, 3 ya actualizados\./i
    );
    expect(statusSpy).toHaveBeenCalledTimes(1);
    expect(onStatusChange).toHaveBeenCalledWith(updatedStatus);

    await user.click(screen.getByRole("button", { name: /Rotar secretos al kid activo/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Error rotando sobres en Vault\./i);
  });

  it("requires trimmed Step-Up MFA code when mfaEnabled=true and surfaces ApiError detail", async () => {
    const user = userEvent.setup();
    const onStatusChange = vi.fn();
    const rotateSpy = vi
      .spyOn(hostGridApi, "rotateVaultSecrets")
      .mockRejectedValueOnce(new ApiError(403, "Step-Up expirado"))
      .mockResolvedValueOnce({ active_kid: "k2", rotated_count: 1, already_current_count: 4 });
    vi.spyOn(hostGridApi, "getVaultStatus").mockResolvedValueOnce(BASE_STATUS);

    render(
      <VaultSection vaultStatus={BASE_STATUS} mfaEnabled={true} onStatusChange={onStatusChange} />
    );

    expect(screen.getByText(/claves: k1, k2/i)).toBeInTheDocument();
    const stepUpInput = screen.getByLabelText(/Código Step-Up MFA/i);
    await user.type(stepUpInput, "   ");
    await user.click(screen.getByRole("button", { name: /Rotar secretos al kid activo/i }));
    expect(screen.getByRole("alert")).toHaveTextContent(/ingresa el código Step-Up TOTP/i);
    expect(rotateSpy).not.toHaveBeenCalled();

    await user.clear(stepUpInput);
    await user.type(stepUpInput, " 123456 ");
    await user.click(screen.getByRole("button", { name: /Rotar secretos al kid activo/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Step-Up expirado");
    expect(rotateSpy).toHaveBeenCalledWith("123456");

    await user.click(screen.getByRole("button", { name: /Rotar secretos al kid activo/i }));
    await waitFor(() => expect(stepUpInput).toHaveValue(""));
    expect(onStatusChange).toHaveBeenCalledWith(BASE_STATUS);
  });
});
