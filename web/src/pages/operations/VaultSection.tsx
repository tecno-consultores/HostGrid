// SPDX-License-Identifier: GPL-3.0-only

import { useState } from "react";
import { RefreshCw } from "lucide-react";
import { ApiError, hostGridApi } from "../../api/client";
import type { VaultRotateResponse, VaultStatusResponse } from "../../types/api";

interface VaultSectionProps {
  readonly vaultStatus: VaultStatusResponse;
  readonly mfaEnabled: boolean;
  readonly onStatusChange: (status: VaultStatusResponse) => void;
}

export function VaultSection({ vaultStatus, mfaEnabled, onStatusChange }: VaultSectionProps) {
  const [vaultStepUpCode, setVaultStepUpCode] = useState("");
  const [vaultRotating, setVaultRotating] = useState(false);
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [vaultNotice, setVaultNotice] = useState<VaultRotateResponse | null>(null);

  const handleRotateVaultSecrets = async () => {
    const stepUpCode = vaultStepUpCode.trim();
    if (mfaEnabled && !stepUpCode) {
      setVaultError(
        "Tu cuenta tiene MFA activo: ingresa el código Step-Up TOTP para rotar secretos."
      );
      return;
    }
    setVaultRotating(true);
    setVaultError(null);
    setVaultNotice(null);
    try {
      const res = await hostGridApi.rotateVaultSecrets(mfaEnabled ? stepUpCode : undefined);
      setVaultStepUpCode("");
      setVaultNotice(res);
      const updated = await hostGridApi.getVaultStatus();
      onStatusChange(updated);
    } catch (err) {
      setVaultError(err instanceof ApiError ? err.detail : "Error rotando sobres en Vault.");
    } finally {
      setVaultRotating(false);
    }
  };

  return (
    <div className="rounded border border-slate-800 bg-slate-950/70 p-3 text-xs">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <h3 className="font-semibold text-slate-100">
            Vault de Secretos AES-256-GCM (Keyring)
          </h3>
          <p className="mt-0.5 text-[11px] text-slate-400 tabular-nums">
            <span className="font-mono text-sky-300">kid={vaultStatus.active_kid}</span> · origen{" "}
            <span className="font-mono">{vaultStatus.key_source}</span> ·{" "}
            {vaultStatus.protected_secrets_count} secretos protegidos ·{" "}
            {vaultStatus.needs_rotation_count} pendientes de rotación (claves:{" "}
            {(vaultStatus.keyring_kids ?? []).join(", ")})
          </p>
        </div>
        <div className="flex flex-wrap items-end gap-2">
          {mfaEnabled && (
            <div>
              <label
                htmlFor="vault-stepup-code"
                className="mb-1 block text-[11px] font-medium text-sky-200"
              >
                Código Step-Up MFA (TOTP 6 dígitos o recuperación)
              </label>
              <input
                id="vault-stepup-code"
                type="text"
                inputMode="text"
                autoComplete="one-time-code"
                spellCheck={false}
                maxLength={24}
                value={vaultStepUpCode}
                onChange={(e) => setVaultStepUpCode(e.target.value)}
                className="w-48 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              />
            </div>
          )}
          <button
            type="button"
            disabled={vaultRotating}
            onClick={() => void handleRotateVaultSecrets()}
            className="inline-flex min-h-7 items-center gap-1.5 rounded border border-sky-700 bg-sky-950 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-900 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{vaultRotating ? "Rotando..." : "Rotar secretos al kid activo"}</span>
          </button>
        </div>
      </div>
      {vaultError && (
        <div role="alert" className="mt-2 rounded border border-red-800 bg-red-950 p-2 text-red-200">
          {vaultError}
        </div>
      )}
      {vaultNotice && (
        <div
          role="status"
          className="mt-2 rounded border border-emerald-800 bg-emerald-950 p-2 text-emerald-200 tabular-nums"
        >
          Rotación Vault ({vaultNotice.active_kid}): {vaultNotice.rotated_count} re-cifrados,{" "}
          {vaultNotice.already_current_count} ya actualizados.
        </div>
      )}
    </div>
  );
}
