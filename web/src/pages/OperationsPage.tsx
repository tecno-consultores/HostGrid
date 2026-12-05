// SPDX-License-Identifier: GPL-3.0-only

import { useCallback, useEffect, useState } from "react";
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
  const [webhooks, setWebhooks] = useState<readonly AlertWebhookItem[]>([]);
  const [webhooksTotal, setWebhooksTotal] = useState(0);
  const [webhooksOffset, setWebhooksOffset] = useState(0);
  const [telemetryRefreshToken, setTelemetryRefreshToken] = useState(0);

  const loadDirectoryAndWebhooks = useCallback(async () => {
    if (!canOperate) return;
    if (!isAdmin) {
      const whRes = await hostGridApi
        .listAlertWebhooks(PAGE_LIMIT, webhooksOffset)
        .catch(() => null);
      if (whRes && Array.isArray(whRes.items)) {
        setWebhooks(whRes.items);
        setWebhooksTotal(typeof whRes.total === "number" ? whRes.total : whRes.items.length);
      }
      return;
    }

    setUsersLoading(true);
    setUsersError(null);
    try {
      const [res, vStatus, whRes] = await Promise.all([
        hostGridApi.listUsers(PAGE_LIMIT, usersOffset),
        hostGridApi.getVaultStatus().catch(() => null),
        hostGridApi.listAlertWebhooks(PAGE_LIMIT, webhooksOffset).catch(() => null),
      ]);
      setUsers(res.items ?? []);
      setUsersTotal(res.total ?? (res.items ?? []).length);
      if (
        vStatus &&
        typeof vStatus.active_kid === "string" &&
        Array.isArray(vStatus.keyring_kids)
      ) {
        setVaultStatus(vStatus);
      }
      if (whRes && Array.isArray(whRes.items)) {
        setWebhooks(whRes.items);
        setWebhooksTotal(typeof whRes.total === "number" ? whRes.total : whRes.items.length);
      }
    } catch (err) {
      setUsersError(err instanceof ApiError ? err.detail : "Error cargando usuarios RBAC.");
    } finally {
      setUsersLoading(false);
    }
  }, [canOperate, isAdmin, usersOffset, webhooksOffset]);

  useEffect(() => {
    void loadDirectoryAndWebhooks();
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
        className="space-y-5 rounded-md border border-slate-800 bg-[#0f172a] p-4"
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
          onPageChange={setWebhooksOffset}
          onReload={loadDirectoryAndWebhooks}
          onTelemetryRefresh={() => setTelemetryRefreshToken((prev) => prev + 1)}
        />
      </section>

      <OpsTelemetryPanel webhooks={webhooks} refreshToken={telemetryRefreshToken} />
    </div>
  );
}
