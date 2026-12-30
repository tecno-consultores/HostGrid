// SPDX-License-Identifier: GPL-3.0-only

import { Suspense, lazy, useEffect, useState } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { ApiError, hostGridApi } from "./api/client";
import { Layout } from "./components/Layout";
import { OpsTelemetryPanel } from "./components/OpsTelemetryPanel";
import { useAuth } from "./context/AuthContext";
import { LoginPage } from "./pages/LoginPage";
import type { AlertWebhookItem } from "./types/api";

const FleetPage = lazy(() => import("./pages/FleetPage").then((m) => ({ default: m.FleetPage })));
const HostDetailPage = lazy(() =>
  import("./pages/HostDetailPage").then((m) => ({ default: m.HostDetailPage }))
);
const CveSearchPage = lazy(() =>
  import("./pages/CveSearchPage").then((m) => ({ default: m.CveSearchPage }))
);
const AirGapImportPage = lazy(() =>
  import("./pages/AirGapImportPage").then((m) => ({ default: m.AirGapImportPage }))
);
const GovernancePage = lazy(() =>
  import("./pages/GovernancePage").then((m) => ({ default: m.GovernancePage }))
);
const OperationsPage = lazy(() =>
  import("./pages/OperationsPage").then((m) => ({ default: m.OperationsPage }))
);

function RouteTitleSync() {
  const { pathname } = useLocation();
  useEffect(() => {
    const title = pathname.startsWith("/hosts/")
      ? "Detalle de Servidor | HostGrid"
      : pathname === "/cves"
        ? "Búsqueda CVE y EOL | HostGrid"
        : pathname === "/import"
          ? "Importar Air-Gapped | HostGrid"
          : pathname === "/governance"
            ? "Gobernanza de Parcheo | HostGrid"
            : pathname === "/telemetry"
              ? "Telemetría Prometheus | HostGrid"
              : pathname === "/operations"
                ? "Operaciones y RBAC | HostGrid"
                : "Flota de Servidores | HostGrid";
    document.title = title;
  }, [pathname]);
  return null;
}

function TelemetryView() {
  const { user } = useAuth();
  const canSeeDeliveries = user?.role === "operator" || user?.role === "admin";
  const [webhooks, setWebhooks] = useState<readonly AlertWebhookItem[]>([]);
  const [webhooksError, setWebhooksError] = useState<string | null>(null);

  useEffect(() => {
    if (!canSeeDeliveries) {
      setWebhooks([]);
      setWebhooksError(null);
      return undefined;
    }
    const controller = new AbortController();
    setWebhooksError(null);
    hostGridApi
      .listAlertWebhooks(100, 0, { signal: controller.signal })
      .then((res) => {
        setWebhooks(Array.isArray(res.items) ? res.items : []);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setWebhooksError(
          err instanceof ApiError
            ? err.detail
            : "Error cargando nombres de webhooks de alertas."
        );
      });
    return () => controller.abort();
  }, [canSeeDeliveries]);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-slate-50">Telemetría del Control Plane</h1>
        <p className="text-xs text-slate-400">
          Exposición Prometheus 0.0.4 autenticada y estado operativo en vivo
        </p>
      </div>
      {webhooksError && (
        <div role="alert" className="rounded-md border border-red-800 bg-red-950 p-3 text-xs text-red-200">
          {webhooksError}
        </div>
      )}
      <OpsTelemetryPanel webhooks={webhooks} showDeliveries={canSeeDeliveries} />
    </div>
  );
}

export function AppRoutes() {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#090e1a] text-sm text-slate-300">
        Verificando sesión...
      </div>
    );
  }

  if (!user) {
    return <LoginPage />;
  }

  return (
    <Layout>
      <RouteTitleSync />
      <Suspense
        fallback={
          <div className="py-8 text-sm text-slate-400" role="status">
            Cargando vista...
          </div>
        }
      >
        <Routes>
          <Route path="/" element={<FleetPage />} />
          <Route path="/hosts/:hostId" element={<HostDetailPage />} />
          <Route path="/cves" element={<CveSearchPage />} />
          <Route path="/import" element={<AirGapImportPage />} />
          <Route path="/governance" element={<GovernancePage />} />
          <Route path="/telemetry" element={<TelemetryView />} />
          <Route path="/operations" element={<OperationsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Suspense>
    </Layout>
  );
}

export default AppRoutes;
