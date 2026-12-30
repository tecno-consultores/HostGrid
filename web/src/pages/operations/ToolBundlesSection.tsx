// SPDX-License-Identifier: GPL-3.0-only

import { useCallback, useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import { Download, PackageCheck, RefreshCw } from "lucide-react";
import { ApiError, hostGridApi } from "../../api/client";
import { PaginationBar } from "../../components/PaginationBar";
import type {
  ToolBundleArch,
  ToolBundleListItem,
  ToolBundleManifestResponse,
} from "../../types/api";
import { triggerFileDownload } from "../../utils/dialog";

const MAX_TOOL_BUNDLE_BYTES = 50 * 1024 * 1024;
const BUNDLE_PAGE_LIMIT = 25;
const SAFE_SEGMENT_RE = /^[a-zA-Z0-9._-]{1,128}$/;

interface ToolBundlesSectionProps {
  readonly isAdmin: boolean;
  readonly onAnnounce: (message: string) => void;
}

export function ToolBundlesSection({ isAdmin, onAnnounce }: ToolBundlesSectionProps) {
  const [bundleTool, setBundleTool] = useState("lynis");
  const [bundleToolTouched, setBundleToolTouched] = useState(false);
  const [bundleVersion, setBundleVersion] = useState("");
  const [bundleVersionTouched, setBundleVersionTouched] = useState(false);
  const [bundleArch, setBundleArch] = useState<ToolBundleArch>("noarch");
  const [bundleFile, setBundleFile] = useState<File | null>(null);
  const [bundleFileError, setBundleFileError] = useState<string | null>(null);
  const [bundleSig, setBundleSig] = useState("");
  const [registeringBundle, setRegisteringBundle] = useState(false);
  const [bundleError, setBundleError] = useState<string | null>(null);
  const [registeredBundle, setRegisteredBundle] = useState<ToolBundleManifestResponse | null>(null);

  const [bundles, setBundles] = useState<readonly ToolBundleListItem[]>([]);
  const [bundlesTotal, setBundlesTotal] = useState(0);
  const [bundlesOffset, setBundlesOffset] = useState(0);
  const [bundlesLoading, setBundlesLoading] = useState(false);
  const [bundlesError, setBundlesError] = useState<string | null>(null);
  const [busyBundleId, setBusyBundleId] = useState<string | null>(null);
  const bundlesAbortRef = useRef<AbortController | null>(null);

  const bundleToolRef = useRef<HTMLInputElement | null>(null);
  const bundleVersionRef = useRef<HTMLInputElement | null>(null);
  const bundleFileRef = useRef<HTMLInputElement | null>(null);

  const bundleToolBad = !SAFE_SEGMENT_RE.test(bundleTool.trim()) || bundleTool.includes("..");
  const bundleVersionBad =
    !SAFE_SEGMENT_RE.test(bundleVersion.trim()) || bundleVersion.includes("..");
  const bundleToolInvalid = bundleToolTouched && bundleToolBad;
  const bundleVersionInvalid = bundleVersionTouched && bundleVersionBad;

  const loadBundles = useCallback(async (offset: number) => {
    bundlesAbortRef.current?.abort();
    const controller = new AbortController();
    bundlesAbortRef.current = controller;
    setBundlesLoading(true);
    setBundlesError(null);
    try {
      const res = await hostGridApi.listToolBundles(BUNDLE_PAGE_LIMIT, offset, controller.signal);
      if (res && Array.isArray(res.items)) {
        setBundles(res.items);
        setBundlesTotal(typeof res.total === "number" ? res.total : res.items.length);
      }
    } catch (err) {
      if (controller.signal.aborted) return;
      setBundlesError(
        err instanceof ApiError ? err.detail : "Error cargando catálogo de bundles portables."
      );
    } finally {
      if (!controller.signal.aborted) setBundlesLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadBundles(bundlesOffset);
    return () => {
      bundlesAbortRef.current?.abort();
    };
  }, [loadBundles, bundlesOffset]);

  const handleBundleFileChange = (evt: ChangeEvent<HTMLInputElement>) => {
    setBundleFileError(null);
    setBundleError(null);
    const picked = evt.target.files?.[0] ?? null;
    if (!picked) {
      setBundleFile(null);
      return;
    }
    if (!picked.name.endsWith(".tar.gz") && !picked.name.endsWith(".tgz")) {
      setBundleFile(null);
      setBundleFileError("Solo se permiten archivos portables .tar.gz (o .tgz).");
      onAnnounce("Error en Archivo portable: formato no admitido, selecciona un .tar.gz o .tgz.");
      evt.target.value = "";
      return;
    }
    if (picked.size > MAX_TOOL_BUNDLE_BYTES) {
      setBundleFile(null);
      setBundleFileError("El bundle supera el límite máximo permitido de 50 MB.");
      onAnnounce("Error en Archivo portable: el archivo excede el límite de 50 MB.");
      evt.target.value = "";
      return;
    }
    setBundleFile(picked);
  };

  const handleRegisterBundle = async (evt: FormEvent<HTMLFormElement>) => {
    evt.preventDefault();
    setBundleToolTouched(true);
    setBundleVersionTouched(true);
    setBundleError(null);
    setBundleFileError(null);
    setRegisteredBundle(null);

    if (bundleToolBad) {
      bundleToolRef.current?.focus();
      return;
    }
    if (bundleVersionBad) {
      bundleVersionRef.current?.focus();
      return;
    }
    if (!bundleFile) {
      setBundleFileError("Selecciona el archivo .tar.gz del bundle portable.");
      bundleFileRef.current?.focus();
      return;
    }

    setRegisteringBundle(true);
    try {
      const manifest = await hostGridApi.registerToolBundle({
        tool_name: bundleTool.trim(),
        version: bundleVersion.trim(),
        arch: bundleArch,
        file: bundleFile,
        signature_b64: bundleSig.trim() || undefined,
      });
      setRegisteredBundle(manifest);
      setBundleVersion("");
      setBundleVersionTouched(false);
      setBundleFile(null);
      setBundleSig("");
      if (bundleFileRef.current) bundleFileRef.current.value = "";
      onAnnounce("");
      setBundlesOffset(0);
      await loadBundles(0);
    } catch (err) {
      setBundleError(
        err instanceof ApiError ? err.detail : "Error registrando bundle portable firmado."
      );
    } finally {
      setRegisteringBundle(false);
    }
  };

  const handleDownloadBundle = async (item: ToolBundleListItem) => {
    setBusyBundleId(item.id);
    setBundleError(null);
    try {
      const { blob } = await hostGridApi.downloadToolBundle(
        item.tool_name,
        item.version,
        item.arch
      );
      triggerFileDownload(blob, "application/gzip", item.filename);
    } catch (err) {
      setBundleError(err instanceof ApiError ? err.detail : "Error descargando bundle portable.");
    } finally {
      setBusyBundleId(null);
    }
  };

  const handleToggleActive = async (item: ToolBundleListItem) => {
    setBusyBundleId(item.id);
    setBundleError(null);
    try {
      await hostGridApi.updateToolBundle(item.id, { is_active: !item.is_active });
      await loadBundles(bundlesOffset);
    } catch (err) {
      setBundleError(err instanceof ApiError ? err.detail : "Error actualizando estado del bundle.");
    } finally {
      setBusyBundleId(null);
    }
  };

  return (
    <section
      aria-labelledby="tool-bundles-heading"
      className="min-w-0 space-y-4 rounded-md border border-slate-800 bg-[#0f172a] p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <PackageCheck className="h-5 w-5 text-sky-400" aria-hidden="true" />
          <h2 id="tool-bundles-heading" className="text-sm font-semibold text-slate-100">
            Registro de Bundles Portables Firmados (Lynis)
          </h2>
        </div>
        <button
          type="button"
          disabled={bundlesLoading}
          onClick={() => void loadBundles(bundlesOffset)}
          className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Actualizar bundles</span>
        </button>
      </div>

      {bundleError && (
        <div role="alert" className="rounded border border-red-800 bg-red-950 p-3 text-xs text-red-200">
          {bundleError}
        </div>
      )}
      {bundlesError && (
        <div role="alert" className="rounded border border-red-800 bg-red-950 p-3 text-xs text-red-200">
          {bundlesError}
        </div>
      )}

      <form
        aria-labelledby="tool-bundles-heading"
        onSubmit={(e) => void handleRegisterBundle(e)}
        noValidate
        className="space-y-3"
      >
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div>
            <label htmlFor="bundle-tool" className="mb-1 block text-xs font-medium text-slate-300">
              Herramienta
            </label>
            <input
              ref={bundleToolRef}
              id="bundle-tool"
              type="text"
              required
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              aria-invalid={bundleToolInvalid ? "true" : "false"}
              aria-describedby={bundleToolInvalid ? "bundle-tool-err" : undefined}
              value={bundleTool}
              onBlur={() => {
                setBundleToolTouched(true);
                if (bundleToolBad) {
                  onAnnounce("Error en Herramienta: usa solo caracteres alfanuméricos, puntos, guiones o guion bajo.");
                }
              }}
              onChange={(e) => setBundleTool(e.target.value)}
              className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100"
            />
            {bundleToolInvalid && (
              <p id="bundle-tool-err" className="mt-1 text-[11px] text-red-300">
                Error: nombre de herramienta inválido.
              </p>
            )}
          </div>

          <div>
            <label
              htmlFor="bundle-version"
              className="mb-1 block text-xs font-medium text-slate-300"
            >
              Versión
            </label>
            <input
              ref={bundleVersionRef}
              id="bundle-version"
              type="text"
              required
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              aria-invalid={bundleVersionInvalid ? "true" : "false"}
              aria-describedby={bundleVersionInvalid ? "bundle-version-err" : undefined}
              value={bundleVersion}
              onBlur={() => {
                setBundleVersionTouched(true);
                if (bundleVersionBad) {
                  onAnnounce("Error en Versión: ingresa una versión válida (ej. 3.1.4).");
                }
              }}
              onChange={(e) => setBundleVersion(e.target.value)}
              placeholder="3.1.4"
              className="hg-field-control w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500"
            />
            {bundleVersionInvalid && (
              <p id="bundle-version-err" className="mt-1 text-[11px] text-red-300">
                Error: versión obligatoria (ej. 3.1.4).
              </p>
            )}
          </div>

          <div>
            <label htmlFor="bundle-arch" className="mb-1 block text-xs font-medium text-slate-300">
              Arquitectura
            </label>
            <select
              id="bundle-arch"
              value={bundleArch}
              onChange={(e) => setBundleArch(e.target.value as ToolBundleArch)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100"
            >
              <option value="noarch">noarch (portable)</option>
              <option value="amd64">amd64</option>
              <option value="arm64">arm64</option>
              <option value="386">386</option>
            </select>
          </div>
        </div>

        <div>
          <label htmlFor="bundle-file" className="mb-1 block text-xs font-medium text-slate-300">
            Archivo portable (.tar.gz)
          </label>
          <input
            ref={bundleFileRef}
            id="bundle-file"
            type="file"
            accept=".tar.gz,.tgz"
            aria-invalid={bundleFileError ? "true" : "false"}
            aria-describedby={bundleFileError ? "bundle-file-err" : undefined}
            onChange={handleBundleFileChange}
            className="hg-field-control block w-full min-w-0 max-w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 file:mr-3 file:rounded file:border-0 file:bg-slate-800 file:px-2.5 file:py-1 file:text-xs file:font-medium file:text-sky-300"
          />
          {bundleFile && (
            <p className="mt-1 font-mono text-[11px] text-emerald-300">
              Seleccionado: {bundleFile.name} ({(bundleFile.size / 1024).toFixed(1)} KB)
            </p>
          )}
          {bundleFileError && (
            <p id="bundle-file-err" className="mt-1 text-[11px] text-red-300">
              {bundleFileError}
            </p>
          )}
        </div>

        <div>
          <label
            htmlFor="bundle-signature"
            className="mb-1 block text-xs font-medium text-slate-300"
          >
            Firma Ed25519 en Base64 (opcional si el servidor tiene clave de firma configurada)
          </label>
          <input
            id="bundle-signature"
            type="text"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            value={bundleSig}
            onChange={(e) => setBundleSig(e.target.value)}
            placeholder="Dejar vacío para firma automática del servidor o pegar .manifest.sig"
            className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500"
          />
        </div>

        <button
          type="submit"
          disabled={registeringBundle}
          className="min-h-8 rounded-md bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300"
        >
          {registeringBundle ? "Registrando y firmando..." : "Registrar Bundle Portable"}
        </button>
      </form>

      {registeredBundle && (
        <div
          role="status"
          className="space-y-1.5 rounded-md border border-emerald-700 bg-emerald-950/60 p-3 text-xs text-emerald-100"
        >
          <p className="font-semibold">
            Bundle portable registrado y publicado para descarga verificada
          </p>
          <p className="font-mono text-[11px]">
            {registeredBundle.tool_name} v{registeredBundle.version} ({registeredBundle.arch}) ·{" "}
            {registeredBundle.filename} ({registeredBundle.size_bytes} bytes)
          </p>
          <p className="break-all font-mono text-[11px] text-emerald-200">
            SHA-256: {registeredBundle.sha256}
          </p>
          <p className="font-mono text-[11px] text-sky-300">
            Descarga: {registeredBundle.download_url}
          </p>
        </div>
      )}

      {bundles.length > 0 && (
        <div className="space-y-2 border-t border-slate-800 pt-3">
          <h3 className="text-xs font-semibold text-slate-200">
            Catálogo de Bundles Registrados ({bundlesTotal})
          </h3>
          <div
            tabIndex={0}
            role="region"
            aria-labelledby="tool-bundles-catalog-caption"
            className="hg-table-wrapper hg-scroller rounded border border-slate-800"
          >
            <table className="hg-data-table text-left text-xs">
              <caption id="tool-bundles-catalog-caption" className="sr-only">
                Catálogo de bundles portables registrados
              </caption>
              <thead>
                <tr className="border-b border-slate-700 text-[11px] uppercase text-slate-300">
                  <th scope="col" className="px-2.5 py-1.5">Herramienta</th>
                  <th scope="col" className="px-2.5 py-1.5">Arch</th>
                  <th scope="col" className="px-2.5 py-1.5">Estado</th>
                  <th scope="col" className="px-2.5 py-1.5">Acciones</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {bundles.map((b) => (
                  <tr key={b.id}>
                    <th scope="row" className="px-2.5 py-1.5 font-mono text-slate-100">
                      {b.tool_name} {b.version}
                    </th>
                    <td data-label="Arch" className="px-2.5 py-1.5 font-mono text-slate-300">
                      {b.arch}
                    </td>
                    <td data-label="Estado" className="px-2.5 py-1.5 font-mono text-[11px]">
                      <span
                        className={`rounded border px-1.5 py-0.5 ${
                          b.is_active
                            ? "border-emerald-700 bg-emerald-950 text-emerald-200"
                            : "border-slate-700 bg-slate-900 text-slate-400"
                        }`}
                      >
                        {b.is_active ? "ACTIVO" : "INACTIVO"}
                      </span>
                    </td>
                    <td data-label="Acciones" className="px-2.5 py-1.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          disabled={busyBundleId === b.id}
                          aria-label={`Descargar ${b.tool_name} ${b.version}`}
                          onClick={() => void handleDownloadBundle(b)}
                          className="inline-flex min-h-6 min-w-6 items-center gap-1 rounded border border-sky-700 bg-sky-950 px-2 py-0.5 text-[11px] text-sky-200 hover:bg-sky-900 disabled:opacity-50"
                        >
                          <Download className="h-3 w-3" aria-hidden="true" />
                          <span>Descargar</span>
                        </button>
                        {isAdmin && (
                          <button
                            type="button"
                            disabled={busyBundleId === b.id}
                            aria-label={`${b.is_active ? "Desactivar" : "Activar"} bundle ${b.tool_name} ${b.version}`}
                            onClick={() => void handleToggleActive(b)}
                            className="min-h-6 rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] text-slate-200 hover:bg-slate-800 disabled:opacity-50"
                          >
                            {b.is_active ? "Desactivar" : "Activar"}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <PaginationBar
            label="bundles registrados"
            total={bundlesTotal}
            limit={BUNDLE_PAGE_LIMIT}
            offset={bundlesOffset}
            disabled={bundlesLoading}
            onPageChange={setBundlesOffset}
          />
        </div>
      )}
    </section>
  );
}
