// SPDX-License-Identifier: GPL-3.0-only

import { type FormEvent, type RefObject } from "react";

interface RevokeCredentialDialogProps {
  readonly dialogRef: RefObject<HTMLDialogElement>;
  readonly hostname: string;
  readonly rationale: string;
  readonly revoking: boolean;
  readonly error: string | null;
  readonly onChangeRationale: (value: string) => void;
  readonly onClose: () => void;
  readonly onSubmit: (evt: FormEvent<HTMLFormElement>) => void;
}

export function RevokeCredentialDialog({
  dialogRef,
  hostname,
  rationale,
  revoking,
  error,
  onChangeRationale,
  onClose,
  onSubmit,
}: RevokeCredentialDialogProps) {
  return (
    <dialog
      ref={dialogRef}
      onClose={onClose}
      aria-labelledby="revoke-cred-title"
      className="w-full max-w-md rounded-lg border border-red-800 bg-[#0f172a] p-5 text-slate-100 shadow-xl"
    >
      <h2 id="revoke-cred-title" className="text-base font-semibold text-slate-50">
        Revocar credencial del agente en {hostname}
      </h2>
      <p className="mt-1 text-xs text-slate-300">
        Esta acción invalida inmediatamente el token Bearer del agente. Para reconectar el nodo
        deberás emitir un nuevo token de enrolamiento.
      </p>

      <form method="post" onSubmit={onSubmit} className="mt-4 space-y-3">
        {error && (
          <div role="alert" className="rounded border border-red-800 bg-red-950 p-2.5 text-xs text-red-200">
            {error}
          </div>
        )}

        <div>
          <label htmlFor="revoke-rationale" className="mb-1 block text-xs font-medium text-slate-300">
            Justificación para bitácora WORM
          </label>
          <input
            id="revoke-rationale"
            name="rationale"
            type="text"
            minLength={3}
            maxLength={500}
            required
            value={rationale}
            onChange={(e) => onChangeRationale(e.target.value)}
            className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          />
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            autoFocus
            data-autofocus=""
            onClick={onClose}
            className="min-h-7 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            Cancelar
          </button>
          <button
            type="submit"
            disabled={revoking}
            className="min-h-7 rounded bg-red-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-600 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            {revoking ? "Revocando..." : "Confirmar revocación"}
          </button>
        </div>
      </form>
    </dialog>
  );
}
