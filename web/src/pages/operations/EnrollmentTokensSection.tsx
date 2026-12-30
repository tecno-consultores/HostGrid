// SPDX-License-Identifier: GPL-3.0-only

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { KeyRound, RefreshCw, Trash2 } from "lucide-react";
import { ApiError, hostGridApi } from "../../api/client";
import { CopyActionButton } from "../../components/CopyActionButton";
import { PaginationBar } from "../../components/PaginationBar";
import type {
  EnrollmentTokenListItem,
  EnrollmentTokenResponse,
  EnvironmentType,
} from "../../types/api";
import { closeModalDialog, openModalDialog } from "../../utils/dialog";

const TOKEN_PAGE_LIMIT = 25;
const UNSAFE_SHELL_OR_WS_RE = /[\s;&|$()`'"<>\\]/;

function hasAsciiControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function isValidAgentServerUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || UNSAFE_SHELL_OR_WS_RE.test(trimmed) || hasAsciiControlChar(trimmed)) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    if (!parsed.host || parsed.username || parsed.password) return false;
    if (parsed.protocol === "https:") return true;
    if (parsed.protocol === "http:") {
      return (
        parsed.hostname === "127.0.0.1" ||
        parsed.hostname === "localhost" ||
        parsed.hostname === "[::1]" ||
        parsed.hostname === "::1"
      );
    }
    return false;
  } catch {
    return false;
  }
}

interface EnrollmentTokensSectionProps {
  readonly onAnnounce: (message: string) => void;
}

export function EnrollmentTokensSection({ onAnnounce }: EnrollmentTokensSectionProps) {
  const [enrollLabel, setEnrollLabel] = useState("");
  const [enrollLabelTouched, setEnrollLabelTouched] = useState(false);
  const [enrollEnv, setEnrollEnv] = useState<EnvironmentType>("prod");
  const [enrollTtlInput, setEnrollTtlInput] = useState("60");
  const [enrollTtlTouched, setEnrollTtlTouched] = useState(false);
  const [enrollServerUrl, setEnrollServerUrl] = useState("https://controlplane.internal:8443");
  const [enrollServerUrlTouched, setEnrollServerUrlTouched] = useState(false);
  const [issuingToken, setIssuingToken] = useState(false);
  const [enrollError, setEnrollError] = useState<string | null>(null);
  const [issuedToken, setIssuedToken] = useState<EnrollmentTokenResponse | null>(null);

  const [tokens, setTokens] = useState<readonly EnrollmentTokenListItem[]>([]);
  const [tokensTotal, setTokensTotal] = useState(0);
  const [tokensOffset, setTokensOffset] = useState(0);
  const [tokensLoading, setTokensLoading] = useState(false);
  const [tokensError, setTokensError] = useState<string | null>(null);
  const tokensAbortRef = useRef<AbortController | null>(null);

  const revokeDialogRef = useRef<HTMLDialogElement | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<EnrollmentTokenListItem | null>(null);
  const [revoking, setRevoking] = useState(false);

  const enrollLabelRef = useRef<HTMLInputElement | null>(null);
  const enrollTtlRef = useRef<HTMLInputElement | null>(null);
  const enrollServerUrlRef = useRef<HTMLInputElement | null>(null);

  const enrollLabelBad = enrollLabel.trim().length < 1 || enrollLabel.trim().length > 128;
  const parsedEnrollTtl = enrollTtlInput.trim() === "" ? Number.NaN : Number(enrollTtlInput);
  const enrollTtlBad =
    !Number.isInteger(parsedEnrollTtl) || parsedEnrollTtl < 5 || parsedEnrollTtl > 10080;
  const enrollServerUrlBad = !isValidAgentServerUrl(enrollServerUrl);
  const enrollLabelInvalid = enrollLabelTouched && enrollLabelBad;
  const enrollTtlInvalid = enrollTtlTouched && enrollTtlBad;
  const enrollServerUrlInvalid = enrollServerUrlTouched && enrollServerUrlBad;

  const loadTokens = useCallback(async (offset: number) => {
    tokensAbortRef.current?.abort();
    const controller = new AbortController();
    tokensAbortRef.current = controller;
    setTokensLoading(true);
    setTokensError(null);
    try {
      const res = await hostGridApi.listEnrollmentTokens(
        TOKEN_PAGE_LIMIT,
        offset,
        controller.signal
      );
      if (res && Array.isArray(res.items)) {
        const total = typeof res.total === "number" ? res.total : res.items.length;
        if (res.items.length === 0 && total > 0 && offset > 0) {
          setTokensOffset(Math.max(0, offset - TOKEN_PAGE_LIMIT));
          return;
        }
        setTokens(res.items);
        setTokensTotal(total);
      }
    } catch (err) {
      if (controller.signal.aborted) return;
      setTokensError(
        err instanceof ApiError ? err.detail : "Error cargando tokens de enrolamiento."
      );
    } finally {
      if (!controller.signal.aborted) setTokensLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadTokens(tokensOffset);
    return () => {
      tokensAbortRef.current?.abort();
    };
  }, [loadTokens, tokensOffset]);

  const handleIssueToken = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    setEnrollLabelTouched(true);
    setEnrollTtlTouched(true);
    setEnrollServerUrlTouched(true);
    setEnrollError(null);

    if (enrollLabelBad) {
      enrollLabelRef.current?.focus();
      return;
    }
    if (enrollTtlBad) {
      enrollTtlRef.current?.focus();
      return;
    }
    if (enrollServerUrlBad) {
      enrollServerUrlRef.current?.focus();
      return;
    }

    setIssuingToken(true);
    try {
      const res = await hostGridApi.createEnrollmentToken({
        label: enrollLabel.trim(),
        environment: enrollEnv,
        ttl_minutes: parsedEnrollTtl,
      });
      setIssuedToken(res);
      setEnrollLabel("");
      setEnrollLabelTouched(false);
      setEnrollTtlTouched(false);
      setEnrollServerUrlTouched(false);
      onAnnounce("");
      setTokensOffset(0);
      await loadTokens(0);
    } catch (err) {
      setEnrollError(
        err instanceof ApiError ? err.detail : "Error emitiendo token de enrolamiento."
      );
    } finally {
      setIssuingToken(false);
    }
  };

  const handleConfirmRevoke = async () => {
    if (!revokeTarget) return;
    setRevoking(true);
    setEnrollError(null);
    try {
      await hostGridApi.deleteEnrollmentToken(revokeTarget.id);
      closeModalDialog(revokeDialogRef.current);
      setRevokeTarget(null);
      if (tokens.length === 1 && tokensOffset > 0) {
        setTokensOffset(Math.max(0, tokensOffset - TOKEN_PAGE_LIMIT));
      } else {
        await loadTokens(tokensOffset);
      }
    } catch (err) {
      setEnrollError(err instanceof ApiError ? err.detail : "Error revocando token.");
      closeModalDialog(revokeDialogRef.current);
    } finally {
      setRevoking(false);
    }
  };

  const safeServerUrl = isValidAgentServerUrl(enrollServerUrl)
    ? enrollServerUrl.trim()
    : "https://controlplane.internal:8443";
  const enrollCommand = issuedToken
    ? `hostgrid-agent enroll --server ${safeServerUrl} --token ${issuedToken.enrollment_token} --mode ${issuedToken.environment === "dmz" ? "relay" : "lan"} --env ${issuedToken.environment} --ca-cert /etc/hostgrid/ca.pem`
    : "";

  return (
    <section
      aria-labelledby="enrollment-tokens-heading"
      className="min-w-0 space-y-4 rounded-md border border-slate-800 bg-[#0f172a] p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <KeyRound className="h-5 w-5 text-sky-400" aria-hidden="true" />
          <h2 id="enrollment-tokens-heading" className="text-sm font-semibold text-slate-100">
            Tokens de Enrolamiento de Agentes
          </h2>
        </div>
        <button
          type="button"
          disabled={tokensLoading}
          onClick={() => void loadTokens(tokensOffset)}
          className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Actualizar tokens</span>
        </button>
      </div>

      {enrollError && (
        <div role="alert" className="rounded border border-red-800 bg-red-950 p-3 text-xs text-red-200">
          {enrollError}
        </div>
      )}
      {tokensError && (
        <div role="alert" className="rounded border border-red-800 bg-red-950 p-3 text-xs text-red-200">
          {tokensError}
        </div>
      )}

      <form
        aria-labelledby="enrollment-tokens-heading"
        onSubmit={(e) => void handleIssueToken(e)}
        noValidate
        className="space-y-3"
      >
        <div>
          <label htmlFor="enroll-label" className="mb-1 block text-xs font-medium text-slate-300">
            Etiqueta del token
          </label>
          <input
            ref={enrollLabelRef}
            id="enroll-label"
            type="text"
            required
            minLength={1}
            maxLength={128}
            aria-invalid={enrollLabelInvalid ? "true" : "false"}
            aria-describedby={enrollLabelInvalid ? "enroll-label-err" : undefined}
            value={enrollLabel}
            onBlur={() => {
              setEnrollLabelTouched(true);
              if (enrollLabelBad) {
                onAnnounce("Error en Etiqueta del token: ingresa entre 1 y 128 caracteres.");
              }
            }}
            onChange={(e) => setEnrollLabel(e.target.value)}
            placeholder="Ej: dmz-web-cluster-01"
            className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          />
          {enrollLabelInvalid && (
            <p id="enroll-label-err" className="mt-1 text-[11px] text-red-300">
              Error: ingresa una etiqueta descriptiva (1–128 caracteres).
            </p>
          )}
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div>
            <label htmlFor="enroll-env" className="mb-1 block text-xs font-medium text-slate-300">
              Entorno objetivo
            </label>
            <select
              id="enroll-env"
              value={enrollEnv}
              onChange={(e) => setEnrollEnv(e.target.value as EnvironmentType)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
            >
              <option value="prod">prod (Producción)</option>
              <option value="dmz">dmz (Zona DMZ / Relay)</option>
              <option value="staging">staging</option>
              <option value="dev">dev</option>
            </select>
          </div>

          <div>
            <label htmlFor="enroll-ttl" className="mb-1 block text-xs font-medium text-slate-300">
              Vigencia TTL (5–10080 min)
            </label>
            <input
              ref={enrollTtlRef}
              id="enroll-ttl"
              type="number"
              required
              min={5}
              max={10080}
              aria-invalid={enrollTtlInvalid ? "true" : "false"}
              aria-describedby={enrollTtlInvalid ? "enroll-ttl-err" : undefined}
              value={enrollTtlInput}
              onBlur={() => {
                setEnrollTtlTouched(true);
                if (enrollTtlBad) {
                  onAnnounce("Error en Vigencia TTL: ingresa un entero entre 5 y 10080 minutos.");
                }
              }}
              onChange={(e) => setEnrollTtlInput(e.target.value)}
              className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 tabular-nums focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            />
            {enrollTtlInvalid && (
              <p id="enroll-ttl-err" className="mt-1 text-[11px] text-red-300">
                Error: la vigencia TTL debe estar entre 5 y 10080 minutos.
              </p>
            )}
          </div>
        </div>

        <div>
          <label
            htmlFor="enroll-server-url"
            className="mb-1 block text-xs font-medium text-slate-300"
          >
            URL HTTPS del Control Plane / Relay (para comando generado)
          </label>
          <input
            ref={enrollServerUrlRef}
            id="enroll-server-url"
            type="url"
            required
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-invalid={enrollServerUrlInvalid ? "true" : "false"}
            aria-describedby={enrollServerUrlInvalid ? "enroll-server-url-err" : undefined}
            value={enrollServerUrl}
            onBlur={() => {
              setEnrollServerUrlTouched(true);
              if (enrollServerUrlBad) {
                onAnnounce(
                  "Error en URL HTTPS del Control Plane: usa https:// válido sin espacios ni metacaracteres."
                );
              }
            }}
            onChange={(e) => setEnrollServerUrl(e.target.value)}
            className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
          />
          {enrollServerUrlInvalid && (
            <p id="enroll-server-url-err" className="mt-1 text-[11px] text-red-300">
              Error: ingresa una URL https:// válida (o loopback http://127.0.0.1) sin espacios ni metacaracteres de shell.
            </p>
          )}
        </div>

        <button
          type="submit"
          disabled={issuingToken}
          className="min-h-8 rounded-md bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300"
        >
          {issuingToken ? "Generando token..." : "Emitir Token de Enrolamiento"}
        </button>
      </form>

      {issuedToken && (
        <div
          role="status"
          className="space-y-3 rounded-md border border-emerald-700 bg-emerald-950/60 p-3 text-xs text-emerald-100"
        >
          <p className="font-semibold">
            Token de un solo uso emitido — cópialo ahora, no volverá a mostrarse en claro
          </p>
          <p className="font-mono text-[11px] text-emerald-200 tabular-nums">
            Etiqueta: {issuedToken.label} · Entorno: {issuedToken.environment} · Expira:{" "}
            {issuedToken.expires_at}
          </p>

          <div className="space-y-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] font-medium text-slate-200">Token secreto</span>
              <CopyActionButton
                value={issuedToken.enrollment_token}
                label="Copiar token de enrolamiento"
              />
            </div>
            <code
              id="issued-enroll-token"
              className="block overflow-x-auto rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-sky-300"
            >
              {issuedToken.enrollment_token}
            </code>
          </div>

          <div className="space-y-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] font-medium text-slate-200">
                Comando listo para el servidor Linux
              </span>
              <CopyActionButton
                value={enrollCommand}
                label="Copiar comando hostgrid-agent enroll"
              />
            </div>
            <pre className="overflow-x-auto rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-slate-100">
              <code id="issued-enroll-command">{enrollCommand}</code>
            </pre>
          </div>
        </div>
      )}

      {tokens.length > 0 && (
        <div className="space-y-2 border-t border-slate-800 pt-3">
          <h3 className="text-xs font-semibold text-slate-200">
            Tokens emitidos ({tokensTotal})
          </h3>
          <div
            tabIndex={0}
            role="region"
            aria-labelledby="enroll-tokens-table-caption"
            className="hg-table-wrapper hg-scroller rounded border border-slate-800"
          >
            <table className="hg-data-table text-left text-xs">
              <caption id="enroll-tokens-table-caption" className="sr-only">
                Lista de tokens de enrolamiento emitidos
              </caption>
              <thead>
                <tr className="border-b border-slate-700 text-[11px] uppercase text-slate-300">
                  <th scope="col" className="px-2.5 py-1.5">Etiqueta</th>
                  <th scope="col" className="px-2.5 py-1.5">Entorno</th>
                  <th scope="col" className="px-2.5 py-1.5">Estado</th>
                  <th scope="col" className="px-2.5 py-1.5">Acción</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {tokens.map((tok) => (
                  <tr key={tok.id}>
                    <th scope="row" className="px-2.5 py-1.5 font-mono text-slate-100">
                      {tok.label}
                    </th>
                    <td data-label="Entorno" className="px-2.5 py-1.5 font-mono text-slate-300">
                      {tok.environment}
                    </td>
                    <td data-label="Estado" className="px-2.5 py-1.5 font-mono text-[11px]">
                      <span
                        className={`rounded border px-1.5 py-0.5 uppercase ${
                          tok.status === "active"
                            ? "border-emerald-700 bg-emerald-950 text-emerald-200"
                            : "border-slate-700 bg-slate-900 text-slate-300"
                        }`}
                      >
                        {tok.status}
                      </span>
                    </td>
                    <td data-label="Acción" className="px-2.5 py-1.5">
                      <button
                        type="button"
                        aria-label={`Revocar token ${tok.label}`}
                        onClick={() => {
                          setRevokeTarget(tok);
                          openModalDialog(revokeDialogRef.current);
                        }}
                        className="inline-flex min-h-6 min-w-6 items-center gap-1 rounded border border-red-800 bg-red-950 px-2 py-0.5 text-[11px] text-red-200 hover:bg-red-900 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
                      >
                        <Trash2 className="h-3 w-3" aria-hidden="true" />
                        <span>Revocar</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <PaginationBar
            label="tokens de enrolamiento"
            total={tokensTotal}
            limit={TOKEN_PAGE_LIMIT}
            offset={tokensOffset}
            disabled={tokensLoading}
            onPageChange={setTokensOffset}
          />
        </div>
      )}

      <dialog
        ref={revokeDialogRef}
        onClose={() => setRevokeTarget(null)}
        aria-labelledby="revoke-token-title"
        className="w-full max-w-md rounded-lg border border-red-800 bg-[#0f172a] p-5 text-slate-100 shadow-xl"
      >
        <h2 id="revoke-token-title" className="text-base font-semibold text-slate-50">
          Revocar token {revokeTarget?.label}
        </h2>
        <p className="mt-2 text-xs text-slate-300">
          El token dejará de ser válido para nuevos enrolamientos de agentes inmediatamente.
        </p>
        <div className="mt-4 flex justify-end gap-2">
          <button
            type="button"
            autoFocus
            data-autofocus=""
            onClick={() => closeModalDialog(revokeDialogRef.current)}
            className="min-h-7 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200"
          >
            Cancelar
          </button>
          <button
            type="button"
            disabled={revoking}
            onClick={() => void handleConfirmRevoke()}
            className="min-h-7 rounded bg-red-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-600 disabled:opacity-50"
          >
            {revoking ? "Revocando..." : "Confirmar revocación de token"}
          </button>
        </div>
      </dialog>
    </section>
  );
}
