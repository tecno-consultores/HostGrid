// SPDX-License-Identifier: GPL-3.0-only

import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, createIdempotencyKey, hostGridApi } from "../../api/client";
import { PaginationBar } from "../../components/PaginationBar";
import type { HostListItem, PatchPlanItem } from "../../types/api";

const HOST_SELECTOR_LIMIT = 20;

interface CreatePatchPlanFormProps {
  readonly initialHosts: readonly HostListItem[];
  readonly initialHostsTotal: number;
  readonly onCreated: (plan: PatchPlanItem) => Promise<void>;
  readonly onError: (message: string) => void;
  readonly onHostsLoaded?: (hosts: readonly HostListItem[]) => void;
}

export function CreatePatchPlanForm({
  initialHosts,
  initialHostsTotal,
  onCreated,
  onError,
  onHostsLoaded,
}: CreatePatchPlanFormProps) {
  const [title, setTitle] = useState("");
  const [titleTouched, setTitleTouched] = useState(false);
  const [packagesInput, setPackagesInput] = useState("");
  const [packagesTouched, setPackagesTouched] = useState(false);
  const [selectedHostIds, setSelectedHostIds] = useState<readonly string[]>([]);
  const [canaryPercentInput, setCanaryPercentInput] = useState("10");
  const [canaryTouched, setCanaryTouched] = useState(false);
  const [maxWavePercentInput, setMaxWavePercentInput] = useState("50");
  const [waveTouched, setWaveTouched] = useState(false);
  const [maxFailedHostsInput, setMaxFailedHostsInput] = useState("0");
  const [maxFailedTouched, setMaxFailedTouched] = useState(false);
  const [safeModeEnabled, setSafeModeEnabled] = useState(true);
  const [rollbackOnUnreachable, setRollbackOnUnreachable] = useState(true);
  const [fieldAnnouncement, setFieldAnnouncement] = useState("");
  const [submitting, setSubmitting] = useState(false);

  // Paginated searchable target host selector (supports >100 hosts)
  const [hostSearch, setHostSearch] = useState("");
  const [hostOffset, setHostOffset] = useState(0);
  const [selectorHosts, setSelectorHosts] = useState<readonly HostListItem[]>(() =>
    initialHosts.slice(0, HOST_SELECTOR_LIMIT)
  );
  const [selectorTotal, setSelectorTotal] = useState(initialHostsTotal);
  const [selectorLoading, setSelectorLoading] = useState(false);
  const [selectorError, setSelectorError] = useState<string | null>(null);

  // Persistent Idempotency-Key per form draft (rotated only after successful creation)
  const draftIdempotencyKeyRef = useRef<string>(createIdempotencyKey());

  const titleInputRef = useRef<HTMLInputElement | null>(null);
  const pkgInputRef = useRef<HTMLInputElement | null>(null);
  const canaryInputRef = useRef<HTMLInputElement | null>(null);
  const waveInputRef = useRef<HTMLInputElement | null>(null);
  const maxFailedInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!hostSearch.trim() && hostOffset === 0) {
      setSelectorHosts(initialHosts.slice(0, HOST_SELECTOR_LIMIT));
      setSelectorTotal(initialHostsTotal);
      setSelectorError(null);
    }
  }, [initialHosts, initialHostsTotal, hostSearch, hostOffset]);

  useEffect(() => {
    if (!hostSearch.trim() && hostOffset === 0) return undefined;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      setSelectorLoading(true);
      setSelectorError(null);
      hostGridApi
        .listHosts(
          { search: hostSearch.trim() || undefined },
          { limit: HOST_SELECTOR_LIMIT, offset: hostOffset, signal: controller.signal }
        )
        .then((res) => {
          const items = res.items;
          setSelectorHosts(items);
          setSelectorTotal(res.total);
          onHostsLoaded?.(items);
        })
        .catch((err) => {
          if (controller.signal.aborted) return;
          setSelectorError(
            err instanceof ApiError ? err.detail : "Error buscando servidores objetivo."
          );
        })
        .finally(() => {
          if (!controller.signal.aborted) setSelectorLoading(false);
        });
    }, 200);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [hostSearch, hostOffset, onHostsLoaded]);

  const titleInvalid = titleTouched && title.trim().length < 3;
  const parsedPackages = packagesInput
    .split(/[\s,]+/)
    .map((p) => p.trim())
    .filter(Boolean);
  const packagesInvalid = packagesTouched && parsedPackages.length === 0;
  const parsedMaxWave =
    maxWavePercentInput.trim() === "" ? Number.NaN : Number(maxWavePercentInput);
  const parsedCanary =
    canaryPercentInput.trim() === "" ? Number.NaN : Number(canaryPercentInput);
  const waveOutOfRange = !Number.isInteger(parsedMaxWave) || parsedMaxWave < 1 || parsedMaxWave > 100;
  const canaryOutOfRange =
    !Number.isInteger(parsedCanary) ||
    parsedCanary < 1 ||
    parsedCanary > 100 ||
    (!waveOutOfRange && parsedCanary > parsedMaxWave);
  const parsedMaxFailed =
    maxFailedHostsInput.trim() === "" ? Number.NaN : Number(maxFailedHostsInput);
  const maxFailedOutOfRange =
    !Number.isInteger(parsedMaxFailed) || parsedMaxFailed < 0 || parsedMaxFailed > 100;
  const canaryInvalid = canaryTouched && canaryOutOfRange;
  const waveInvalid = waveTouched && waveOutOfRange;
  const maxFailedInvalid = maxFailedTouched && maxFailedOutOfRange;

  const toggleHost = (hostId: string) => {
    setSelectedHostIds((prev) =>
      prev.includes(hostId) ? prev.filter((id) => id !== hostId) : [...prev, hostId]
    );
  };

  const handleSubmit = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    setTitleTouched(true);
    setPackagesTouched(true);
    setCanaryTouched(true);
    setWaveTouched(true);
    setMaxFailedTouched(true);

    if (title.trim().length < 3) {
      titleInputRef.current?.focus();
      return;
    }
    if (parsedPackages.length === 0) {
      pkgInputRef.current?.focus();
      return;
    }
    if (canaryOutOfRange) {
      canaryInputRef.current?.focus();
      return;
    }
    if (waveOutOfRange) {
      waveInputRef.current?.focus();
      return;
    }
    if (maxFailedOutOfRange) {
      maxFailedInputRef.current?.focus();
      return;
    }
    if (selectedHostIds.length === 0) {
      onError("Selecciona al menos un servidor objetivo para el plan de parcheo.");
      return;
    }

    setSubmitting(true);
    try {
      const created = await hostGridApi.createPatchPlan(
        {
          title: title.trim(),
          target_host_ids: selectedHostIds,
          packages: parsedPackages,
          canary_percent: parsedCanary,
          max_wave_percent: parsedMaxWave,
          safe_mode_enabled: safeModeEnabled,
          max_failed_hosts: parsedMaxFailed,
          rollback_on_unreachable: rollbackOnUnreachable,
        },
        draftIdempotencyKeyRef.current
      );
      draftIdempotencyKeyRef.current = createIdempotencyKey();
      setTitle("");
      setTitleTouched(false);
      setPackagesInput("");
      setPackagesTouched(false);
      setCanaryPercentInput("10");
      setCanaryTouched(false);
      setMaxWavePercentInput("50");
      setWaveTouched(false);
      setMaxFailedHostsInput("0");
      setMaxFailedTouched(false);
      setSafeModeEnabled(true);
      setRollbackOnUnreachable(true);
      setFieldAnnouncement("");
      setSelectedHostIds([]);
      await onCreated(created);
    } catch (err) {
      onError(err instanceof ApiError ? err.detail : "Error creando plan de parcheo.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section
      aria-labelledby="create-plan-heading"
      className="rounded-md border border-slate-800 bg-[#0f172a] p-4"
    >
      <h2 id="create-plan-heading" className="text-sm font-semibold text-slate-100">
        Crear Plan de Parcheo Gobernado (Maker)
      </h2>
      <form
        aria-labelledby="create-plan-heading"
        onSubmit={(e) => void handleSubmit(e)}
        noValidate
        className="mt-3 space-y-4"
      >
        <div aria-live="polite" className="sr-only">
          {fieldAnnouncement}
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div>
            <label htmlFor="plan-title" className="mb-1 block text-xs font-medium text-slate-300">
              Título del plan
            </label>
            <input
              ref={titleInputRef}
              id="plan-title"
              type="text"
              required
              minLength={3}
              aria-invalid={titleInvalid ? "true" : "false"}
              aria-describedby={titleInvalid ? "plan-title-err" : undefined}
              value={title}
              onBlur={() => {
                setTitleTouched(true);
                if (title.trim().length < 3) {
                  setFieldAnnouncement("Error en Título del plan: ingresa al menos 3 caracteres.");
                }
              }}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Ej: Parcheo OpenSSH CVE-2024-6387"
              className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder-slate-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            />
            {titleInvalid && (
              <p id="plan-title-err" className="mt-1 text-[11px] text-red-300">
                Error: ingresa un título de al menos 3 caracteres.
              </p>
            )}
          </div>

          <div>
            <label
              htmlFor="plan-packages"
              className="mb-1 block text-xs font-medium text-slate-300"
            >
              Paquetes a actualizar (separados por coma o espacio)
            </label>
            <input
              ref={pkgInputRef}
              id="plan-packages"
              type="text"
              required
              aria-invalid={packagesInvalid ? "true" : "false"}
              aria-describedby={packagesInvalid ? "plan-packages-err" : undefined}
              value={packagesInput}
              onBlur={() => {
                setPackagesTouched(true);
                if (parsedPackages.length === 0) {
                  setFieldAnnouncement("Error en Paquetes: indica al menos un paquete válido.");
                }
              }}
              onChange={(e) => setPackagesInput(e.target.value)}
              placeholder="openssh-server, openssl"
              className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            />
            {packagesInvalid && (
              <p id="plan-packages-err" className="mt-1 text-[11px] text-red-300">
                Error: indica al menos un paquete válido.
              </p>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div>
            <label
              htmlFor="plan-canary-pct"
              className="mb-1 block text-xs font-medium text-slate-300"
            >
              Porcentaje Oleada Canario (1–100%)
            </label>
            <input
              ref={canaryInputRef}
              id="plan-canary-pct"
              type="number"
              required
              min={1}
              max={100}
              aria-invalid={canaryInvalid ? "true" : "false"}
              aria-describedby={canaryInvalid ? "plan-canary-err" : undefined}
              value={canaryPercentInput}
              onBlur={() => {
                setCanaryTouched(true);
                if (canaryOutOfRange) {
                  setFieldAnnouncement(
                    "Error en Porcentaje Canario: debe estar entre 1 y 100 y no superar el máximo por oleada."
                  );
                }
              }}
              onChange={(e) => setCanaryPercentInput(e.target.value)}
              className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 tabular-nums focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            />
            {canaryInvalid && (
              <p id="plan-canary-err" className="mt-1 text-[11px] text-red-300">
                Error: el porcentaje canario debe estar entre 1 y 100 y no superar el máximo por oleada.
              </p>
            )}
          </div>
          <div>
            <label
              htmlFor="plan-wave-pct"
              className="mb-1 block text-xs font-medium text-slate-300"
            >
              Máximo por Oleada (1–100%)
            </label>
            <input
              ref={waveInputRef}
              id="plan-wave-pct"
              type="number"
              required
              min={1}
              max={100}
              aria-invalid={waveInvalid ? "true" : "false"}
              aria-describedby={waveInvalid ? "plan-wave-err" : undefined}
              value={maxWavePercentInput}
              onBlur={() => {
                setWaveTouched(true);
                if (waveOutOfRange) {
                  setFieldAnnouncement(
                    "Error en Máximo por Oleada: ingresa un entero entre 1 y 100."
                  );
                }
              }}
              onChange={(e) => setMaxWavePercentInput(e.target.value)}
              className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 tabular-nums focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            />
            {waveInvalid && (
              <p id="plan-wave-err" className="mt-1 text-[11px] text-red-300">
                Error: el máximo por oleada debe ser un entero entre 1 y 100.
              </p>
            )}
          </div>
        </div>

        <fieldset className="space-y-3 rounded border border-slate-800 bg-slate-950/60 p-3">
          <legend className="px-1 text-xs font-medium text-slate-300">
            Política Safe Mode y Rollback
          </legend>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3 md:items-start">
            <div>
              <label
                htmlFor="plan-max-failed"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                Máx. hosts fallidos tolerados (0–100)
              </label>
              <input
                ref={maxFailedInputRef}
                id="plan-max-failed"
                type="number"
                required
                min={0}
                max={100}
                aria-invalid={maxFailedInvalid ? "true" : "false"}
                aria-describedby={maxFailedInvalid ? "plan-max-failed-err" : undefined}
                value={maxFailedHostsInput}
                onBlur={() => {
                  setMaxFailedTouched(true);
                  if (maxFailedOutOfRange) {
                    setFieldAnnouncement(
                      "Error en Máx. hosts fallidos: ingresa un entero entre 0 y 100."
                    );
                  }
                }}
                onChange={(e) => setMaxFailedHostsInput(e.target.value)}
                className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 tabular-nums focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              />
              {maxFailedInvalid && (
                <p id="plan-max-failed-err" className="mt-1 text-[11px] text-red-300">
                  Error: el máximo de hosts fallidos debe ser un entero entre 0 y 100.
                </p>
              )}
            </div>

            <label className="mt-1 flex cursor-pointer items-start gap-2 rounded border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-200 md:mt-5">
              <input
                id="plan-safe-mode"
                type="checkbox"
                checked={safeModeEnabled}
                onChange={(e) => setSafeModeEnabled(e.target.checked)}
                className="mt-0.5"
              />
              <span>Habilitar Safe Mode (rollback automático al superar umbral de fallos)</span>
            </label>

            <label className="mt-1 flex cursor-pointer items-start gap-2 rounded border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-200 md:mt-5">
              <input
                id="plan-rollback-unreachable"
                type="checkbox"
                checked={rollbackOnUnreachable}
                onChange={(e) => setRollbackOnUnreachable(e.target.checked)}
                className="mt-0.5"
              />
              <span>Activar rollback si un servidor queda inalcanzable tras el parcheo</span>
            </label>
          </div>
        </fieldset>

        <fieldset className="space-y-2">
          <legend className="text-xs font-medium text-slate-300">
            Servidores objetivo ({selectedHostIds.length} seleccionados)
          </legend>
          <div className="flex flex-wrap items-center justify-end gap-2">
            <input
              type="search"
              aria-label="Filtrar servidores objetivo"
              value={hostSearch}
              onChange={(e) => {
                setHostOffset(0);
                setHostSearch(e.target.value);
              }}
              placeholder="Buscar servidor objetivo..."
              className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-100 placeholder-slate-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
            />
          </div>
          {selectorError && (
            <div role="alert" className="rounded border border-red-800 bg-red-950 p-2 text-xs text-red-200">
              {selectorError}
            </div>
          )}
          {selectorHosts.length === 0 ? (
            <p className="text-xs text-slate-400">
              {selectorLoading
                ? "Buscando servidores..."
                : "No hay servidores registrados en la flota."}
            </p>
          ) : (
            <>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {selectorHosts.map((h) => (
                  <label
                    key={h.id}
                    className="flex cursor-pointer items-center justify-between gap-2 rounded border border-slate-800 bg-slate-950 px-2.5 py-2 text-xs"
                  >
                    <span className="inline-flex items-center gap-2 font-mono text-slate-100">
                      <input
                        type="checkbox"
                        checked={selectedHostIds.includes(h.id)}
                        onChange={() => toggleHost(h.id)}
                      />
                      <span>{h.hostname}</span>
                    </span>
                    <span
                      className={`font-mono text-[10px] ${
                        h.repo_access_ok ? "text-emerald-300" : "text-red-300"
                      }`}
                    >
                      {h.repo_access_ok ? "Repo OK" : "Sin Repo"}
                    </span>
                  </label>
                ))}
              </div>
              {selectorTotal > HOST_SELECTOR_LIMIT && (
                <PaginationBar
                  label="servidores objetivo"
                  total={selectorTotal}
                  limit={HOST_SELECTOR_LIMIT}
                  offset={hostOffset}
                  disabled={selectorLoading}
                  onPageChange={setHostOffset}
                />
              )}
            </>
          )}
        </fieldset>

        <button
          type="submit"
          disabled={submitting}
          className="min-h-8 rounded-md bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300"
        >
          {submitting ? "Verificando repositorios..." : "Crear Plan y Ejecutar Precheck"}
        </button>
      </form>
    </section>
  );
}
