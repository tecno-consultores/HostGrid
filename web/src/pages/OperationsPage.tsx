// SPDX-License-Identifier: GPL-3.0-only

import { useCallback, useEffect, useRef, useState } from "react";
import { ShieldAlert } from "lucide-react";
import { ApiError, hostGridApi } from "../api/client";
import { OpsTelemetryPanel } from "../components/OpsTelemetryPanel";
import { useAuth } from "../context/AuthContext";
import type { AlertWebhookItem, UserProfile, VaultStatusResponse } from "../types/api";
import { AlertWebhooksSection } from "./operations/AlertWebhooksSection";
import { EnrollmentTokensSection } from "./operations/EnrollmentTokensSection";
import { ToolBundlesSection } from "./operations/ToolBundlesSection";
import { UsersRbacSection } from "./operations/UsersRbacSection";
import { VaultSection } from "./operations/VaultSection";

const PAGE_LIMIT = 25;

export function OperationsPage() {
  const { user } = useAuth();
  const canOperate = user?.role === "operator" || user?.role === "admin";
  const isAdmin = user?.role === "admin";

  const [fieldAnnouncement, setFieldAnnouncement] = useState("");
  const [users, setUsers] = useState<readonly UserProfile[]>([]);
  const [usersTotal, setUsersTotal] = useState(0);
  const [usersOffset, setUsersOffset] = useState(0);
  const [usersLoading, setUsersLoading] = useState(false);
  const [usersError, setUsersError] = useState<string | null>(null);

  const [vaultStatus, setVaultStatus] = useState<VaultStatusResponse | null>(null);
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [webhooks, setWebhooks] = useState<readonly AlertWebhookItem[]>([]);
  const [webhooksTotal, setWebhooksTotal] = useState(0);
  const [webhooksOffset, setWebhooksOffset] = useState(0);
  const [webhooksLoading, setWebhooksLoading] = useState(false);
  const [webhooksError, setWebhooksError] = useState<string | null>(null);
  const [telemetryRefreshToken, setTelemetryRefreshToken] = useState(0);
  const loadAbortRef = useRef<AbortController | null>(null);

  const loadDirectoryAndWebhooks = useCallback(async () => {
    if (!canOperate) return;
    loadAbortRef.current?.abort();
    const controller = new AbortController();
    loadAbortRef.current = controller;
    const { signal } = controller;

    if (!isAdmin) {
      setWebhooksLoading(true);
      setWebhooksError(null);
      try {
        const whRes = await hostGridApi.listAlertWebhooks(PAGE_LIMIT, webhooksOffset, { signal });
        const items = whRes.items;
        const total = whRes.total;
        if (items.length === 0 && total > 0 && webhooksOffset > 0) {
          setWebhooksOffset(Math.max(0, webhooksOffset - PAGE_LIMIT));
          return;
        }
        setWebhooks(items);
        setWebhooksTotal(total);
      } catch (err) {
        if (signal.aborted) return;
        setWebhooksError(
          err instanceof ApiError ? err.detail : "Error cargando webhooks de alerta."
        );
      } finally {
        if (!signal.aborted) setWebhooksLoading(false);
      }
      return;
    }

    setUsersLoading(true);
    setWebhooksLoading(true);
    setUsersError(null);
    setVaultError(null);
    setWebhooksError(null);
    try {
      const [usersRes, vaultRes, whRes] = await Promise.allSettled([
        hostGridApi.listUsers(PAGE_LIMIT, usersOffset, signal),
        hostGridApi.getVaultStatus(signal),
        hostGridApi.listAlertWebhooks(PAGE_LIMIT, webhooksOffset, { signal }),
      ]);
      if (signal.aborted) return;

      if (usersRes.status === "fulfilled") {
        const items = usersRes.value.items;
        const total = usersRes.value.total;
        if (items.length === 0 && total > 0 && usersOffset > 0) {
          setUsersOffset(Math.max(0, usersOffset - PAGE_LIMIT));
        } else {
          setUsers(items);
          setUsersTotal(total);
        }
      } else {
        setUsersError(
          usersRes.reason instanceof ApiError
            ? usersRes.reason.detail
            : "Error cargando usuarios RBAC."
        );
      }

      if (vaultRes.status === "fulfilled") {
        const vStatus = vaultRes.value;
        if (
          vStatus &&
          typeof vStatus.active_kid === "string" &&
          Array.isArray(vStatus.keyring_kids)
        ) {
          setVaultStatus(vStatus);
        }
      } else {
        setVaultError(
          vaultRes.reason instanceof ApiError
            ? vaultRes.reason.detail
            : "Error consultando estado del Vault de secretos."
        );
      }

      if (whRes.status === "fulfilled") {
        const items = whRes.value.items;
        const total = whRes.value.total;
        if (items.length === 0 && total > 0 && webhooksOffset > 0) {
          setWebhooksOffset(Math.max(0, webhooksOffset - PAGE_LIMIT));
        } else {
          setWebhooks(items);
          setWebhooksTotal(total);
        }
      } else {
        setWebhooksError(
          whRes.reason instanceof ApiError
            ? whRes.reason.detail
            : "Error cargando webhooks de alerta."
        );
      }
    } finally {
      if (!signal.aborted) {
        setUsersLoading(false);
        setWebhooksLoading(false);
      }
    }
  }, [canOperate, isAdmin, usersOffset, webhooksOffset]);

  useEffect(() => {
    void loadDirectoryAndWebhooks();
    return () => {
      loadAbortRef.current?.abort();
    };
  }, [loadDirectoryAndWebhooks]);

  if (!canOperate) {
    return (
      <div className="space-y-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-50">
            Operaciones y Administración RBAC
          </h1>
          <p className="text-xs text-slate-400">
            Tokens de enrolamiento de agentes, catálogo de bundles firmados y gestión de usuarios
          </p>
        </div>
        <div
          role="status"
          className="flex items-start gap-2 rounded-md border border-amber-700 bg-amber-950 p-4 text-xs text-amber-200"
        >
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            Tu rol actual (<strong className="font-mono uppercase">{user?.role}</strong>) no tiene
            permisos en esta sección. Según la matriz RBAC (SPEC.md §1.2), se requiere rol{" "}
            <code className="font-mono">operator</code> o <code className="font-mono">admin</code>{" "}
            para emitir tokens y registrar bundles, y <code className="font-mono">admin</code> para
            gestionar usuarios.
          </span>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div aria-live="polite" className="sr-only">
        {fieldAnnouncement}
      </div>

      <div>
        <h1 className="text-xl font-semibold text-slate-50">
          Operaciones y Administración RBAC
        </h1>
        <p className="text-xs text-slate-400">
          Emisión de tokens de enrolamiento de un solo uso, registro de bundles portables firmados (Lynis) y administración de cuentas RBAC
        </p>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <EnrollmentTokensSection onAnnounce={setFieldAnnouncement} />
        <ToolBundlesSection isAdmin={isAdmin} onAnnounce={setFieldAnnouncement} />
      </div>

      <section
        aria-labelledby="rbac-users-heading"
        className="min-w-0 space-y-5 rounded-md border border-slate-800 bg-[#0f172a] p-4"
      >
        <UsersRbacSection
          currentUser={user}
          isAdmin={isAdmin}
          users={users}
          usersTotal={usersTotal}
          usersLimit={PAGE_LIMIT}
          usersOffset={usersOffset}
          loading={usersLoading}
          error={usersError}
          onReload={loadDirectoryAndWebhooks}
          onPageChange={setUsersOffset}
          onAnnounce={setFieldAnnouncement}
        />

        {isAdmin && vaultError && (
          <div role="alert" className="rounded border border-red-800 bg-red-950 p-3 text-xs text-red-200">
            {vaultError}
          </div>
        )}

        {isAdmin && vaultStatus && (
          <VaultSection
            vaultStatus={vaultStatus}
            mfaEnabled={Boolean(user?.mfa_enabled)}
            onStatusChange={setVaultStatus}
          />
        )}

        <AlertWebhooksSection
          isAdmin={isAdmin}
          webhooks={webhooks}
          total={webhooksTotal}
          limit={PAGE_LIMIT}
          offset={webhooksOffset}
          loading={webhooksLoading}
          loadError={webhooksError}
          onPageChange={setWebhooksOffset}
          onReload={loadDirectoryAndWebhooks}
          onTelemetryRefresh={() => setTelemetryRefreshToken((prev) => prev + 1)}
        />
      </section>

      <OpsTelemetryPanel webhooks={webhooks} refreshToken={telemetryRefreshToken} />
    </div>
  );
}
