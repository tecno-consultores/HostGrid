// SPDX-License-Identifier: GPL-3.0-only

import { useCallback, useEffect, useRef, useState } from "react";
import { RefreshCw } from "lucide-react";
import { ApiError, hostGridApi } from "../api/client";
import { useAuth } from "../context/AuthContext";
import type {
  AuditLogItem,
  HostListItem,
  PatchPlanItem,
  WaveHealthReportInput,
} from "../types/api";
import { closeModalDialog, openModalDialog } from "../utils/dialog";
import { CreatePatchPlanForm } from "./governance/CreatePatchPlanForm";
import { PatchPlanDetailDialog } from "./governance/PatchPlanDetailDialog";
import { PatchPlanQueue } from "./governance/PatchPlanQueue";
import { WormAuditTable } from "./governance/WormAuditTable";

const PLANS_LIMIT = 25;
const AUDIT_LIMIT = 25;
const HOSTS_LIMIT = 100;

export function GovernancePage() {
  const { user } = useAuth();
  const canOperate = user?.role === "operator" || user?.role === "admin";
  const canApprove = user?.role === "approver" || user?.role === "admin";

  const [plans, setPlans] = useState<readonly PatchPlanItem[]>([]);
  const [plansTotal, setPlansTotal] = useState(0);
  const [plansOffset, setPlansOffset] = useState(0);
  const [statusFilter, setStatusFilter] = useState("");
  const [plansLoading, setPlansLoading] = useState(true);
  const [plansError, setPlansError] = useState<string | null>(null);

  const [hosts, setHosts] = useState<readonly HostListItem[]>([]);
  const [hostsTotal, setHostsTotal] = useState(0);
  const [hostsError, setHostsError] = useState<string | null>(null);
  const [discoveredHostNames, setDiscoveredHostNames] = useState<ReadonlyMap<string, string>>(
    () => new Map()
  );

  const [auditLogs, setAuditLogs] = useState<readonly AuditLogItem[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditOffset, setAuditOffset] = useState(0);
  const [auditLoading, setAuditLoading] = useState(true);
  const [auditError, setAuditError] = useState<string | null>(null);

  const [busyPlanId, setBusyPlanId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const detailDialogRef = useRef<HTMLDialogElement | null>(null);
  const [detailPlan, setDetailPlan] = useState<PatchPlanItem | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const plansAbortRef = useRef<AbortController | null>(null);
  const hostsAbortRef = useRef<AbortController | null>(null);
  const auditAbortRef = useRef<AbortController | null>(null);
  const detailAbortRef = useRef<AbortController | null>(null);

  const hostNameById = new Map<string, string>(discoveredHostNames);
  for (const h of hosts) {
    hostNameById.set(h.id, h.hostname);
  }

  const mergeDiscoveredHosts = useCallback((loaded: readonly HostListItem[]) => {
    setDiscoveredHostNames((prev) => {
      const next = new Map(prev);
      for (const h of loaded) {
        next.set(h.id, h.hostname);
      }
      return next;
    });
  }, []);

  const loadPlans = useCallback(async (pOffset: number, pStatus: string) => {
    plansAbortRef.current?.abort();
    const controller = new AbortController();
    plansAbortRef.current = controller;
    setPlansLoading(true);
    setPlansError(null);
    try {
      const plansRes = await hostGridApi.listPatchPlans(
        pStatus || undefined,
        PLANS_LIMIT,
        pOffset,
        controller.signal
      );
      setPlans(plansRes.items ?? []);
      setPlansTotal(plansRes.total ?? (plansRes.items ?? []).length);
    } catch (err) {
      if (controller.signal.aborted) return;
      setPlansError(err instanceof ApiError ? err.detail : "Error cargando cola de gobernanza.");
    } finally {
      if (!controller.signal.aborted) setPlansLoading(false);
    }
  }, []);

  const loadHosts = useCallback(async () => {
    hostsAbortRef.current?.abort();
    const controller = new AbortController();
    hostsAbortRef.current = controller;
    setHostsError(null);
    try {
      const hostsRes = await hostGridApi.listHosts(
        {},
        { limit: HOSTS_LIMIT, offset: 0, signal: controller.signal }
      );
      setHosts(hostsRes.items ?? []);
      setHostsTotal(hostsRes.total ?? (hostsRes.items ?? []).length);
    } catch (err) {
      if (controller.signal.aborted) return;
      setHostsError(
        err instanceof ApiError ? err.detail : "Error cargando servidores para gobernanza."
      );
    }
  }, []);

  const loadAuditLogs = useCallback(async (aOffset: number) => {
    auditAbortRef.current?.abort();
    const controller = new AbortController();
    auditAbortRef.current = controller;
    setAuditLoading(true);
    setAuditError(null);
    try {
      const auditRes = await hostGridApi.listAuditLogs(AUDIT_LIMIT, aOffset, controller.signal);
      setAuditLogs(auditRes.items ?? []);
      setAuditTotal(auditRes.total ?? (auditRes.items ?? []).length);
    } catch (err) {
      if (controller.signal.aborted) return;
      setAuditError(err instanceof ApiError ? err.detail : "Error cargando bitácora WORM.");
    } finally {
      if (!controller.signal.aborted) setAuditLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadPlans(plansOffset, statusFilter);
    return () => {
      plansAbortRef.current?.abort();
    };
  }, [loadPlans, plansOffset, statusFilter]);

  useEffect(() => {
    void loadHosts();
    return () => {
      hostsAbortRef.current?.abort();
    };
  }, [loadHosts]);

  useEffect(() => {
    void loadAuditLogs(auditOffset);
    return () => {
      auditAbortRef.current?.abort();
    };
  }, [loadAuditLogs, auditOffset]);

  const reloadAll = useCallback(async () => {
    await Promise.all([
      loadPlans(plansOffset, statusFilter),
      loadHosts(),
      loadAuditLogs(auditOffset),
    ]);
  }, [loadPlans, loadHosts, loadAuditLogs, plansOffset, statusFilter, auditOffset]);

  useEffect(() => {
    return () => {
      detailAbortRef.current?.abort();
    };
  }, []);

  const closeDetailDialog = () => {
    detailAbortRef.current?.abort();
    detailAbortRef.current = null;
    closeModalDialog(detailDialogRef.current);
    setDetailPlan(null);
    setDetailLoading(false);
  };

  const handleInspectPlan = async (planId: string) => {
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;
    setDetailPlan(null);
    setDetailLoading(true);
    openModalDialog(detailDialogRef.current);
    try {
      const full = await hostGridApi.getPatchPlan(planId, controller.signal);
      if (controller.signal.aborted) return;
      setDetailPlan(full);
    } catch (err) {
      if (controller.signal.aborted) return;
      closeModalDialog(detailDialogRef.current);
      setError(err instanceof ApiError ? err.detail : "Error consultando detalle del plan.");
    } finally {
      if (!controller.signal.aborted) {
        detailAbortRef.current = null;
        setDetailLoading(false);
      }
    }
  };

  const handleSubmitDryRun = async (plan: PatchPlanItem) => {
    setBusyPlanId(plan.id);
    setError(null);
    setNotice(null);
    try {
      const updated = await hostGridApi.submitPatchDryRun(
        plan.id,
        plan.target_host_ids.map((hid) => ({
          host_id: hid,
          succeeded: true,
          repo_verified: true,
          planned_changes_count: plan.packages.length,
        }))
      );
      setNotice(`Dry-Run registrado. Estado actual: ${updated.status}.`);
      await Promise.all([loadPlans(plansOffset, statusFilter), loadAuditLogs(auditOffset)]);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Error registrando simulación Dry-Run.");
    } finally {
      setBusyPlanId(null);
    }
  };

  const handleDecision = async (
    plan: PatchPlanItem,
    decision: "approved" | "rejected",
    rawRationale: string,
    rawStepUp: string
  ): Promise<boolean> => {
    const rationale = rawRationale.trim();
    if (rationale.length < 3) {
      setError("Ingresa una justificación auditable (mínimo 3 caracteres) para decidir el plan.");
      return false;
    }
    const stepUpCode = rawStepUp.trim();
    if (user?.mfa_enabled && !stepUpCode) {
      setError(
        "Tu cuenta tiene MFA activo: ingresa el código Step-Up TOTP para confirmar la decisión."
      );
      return false;
    }
    setBusyPlanId(plan.id);
    setError(null);
    setNotice(null);
    try {
      const updated = await hostGridApi.decidePatchPlan(
        plan.id,
        decision,
        rationale,
        user?.mfa_enabled ? stepUpCode : undefined
      );
      setNotice(`Decisión Maker-Checker registrada: ${updated.status}.`);
      await Promise.all([loadPlans(plansOffset, statusFilter), loadAuditLogs(auditOffset)]);
      return true;
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Error registrando decisión Maker-Checker.");
      return false;
    } finally {
      setBusyPlanId(null);
    }
  };

  const handleCancelPlan = async (plan: PatchPlanItem, rationale: string): Promise<boolean> => {
    setBusyPlanId(plan.id);
    setError(null);
    setNotice(null);
    try {
      const updated = await hostGridApi.cancelPatchPlan(plan.id, rationale);
      setNotice(`Plan "${updated.title}" cancelado (${updated.status}).`);
      await Promise.all([loadPlans(plansOffset, statusFilter), loadAuditLogs(auditOffset)]);
      return true;
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Error cancelando plan de parcheo.");
      return false;
    } finally {
      setBusyPlanId(null);
    }
  };

  const handleStartCanary = async (planId: string, rawStepUp: string): Promise<boolean> => {
    const stepUpCode = rawStepUp.trim();
    if (user?.mfa_enabled && !stepUpCode) {
      setError(
        "Tu cuenta tiene MFA activo: ingresa el código Step-Up TOTP para iniciar la oleada canario."
      );
      return false;
    }
    setBusyPlanId(planId);
    setError(null);
    setNotice(null);
    try {
      const updated = await hostGridApi.startCanaryExecution(
        planId,
        user?.mfa_enabled ? stepUpCode : undefined
      );
      setNotice(`Oleada canario iniciada (${updated.status}).`);
      await Promise.all([loadPlans(plansOffset, statusFilter), loadAuditLogs(auditOffset)]);
      return true;
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Error iniciando oleada canario.");
      return false;
    } finally {
      setBusyPlanId(null);
    }
  };

  const handleReportWave = async (plan: PatchPlanItem, payload: WaveHealthReportInput) => {
    setBusyPlanId(plan.id);
    setError(null);
    setNotice(null);
    try {
      const updated = await hostGridApi.reportWaveHealth(plan.id, payload);
      setNotice(`Ola #${payload.wave_number} evaluada. Estado del plan: ${updated.status}.`);
      await Promise.all([loadPlans(plansOffset, statusFilter), loadAuditLogs(auditOffset)]);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Error reportando salud de la oleada.");
    } finally {
      setBusyPlanId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-50">
            Gobernanza de Parcheo (Maker-Checker &amp; Canario)
          </h1>
          <p className="text-xs text-slate-400">
            Pre-verificación de repositorios firmados, Dry-Run obligatorio, separación de funciones Maker-Checker, oleadas canario y Safe Mode
          </p>
        </div>
        <button
          type="button"
          onClick={() => void reloadAll()}
          className="inline-flex min-h-7 pointer-coarse:min-h-[44px] items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

      {error && (
        <div role="alert" className="rounded-md border border-red-800 bg-red-950 p-3 text-sm text-red-200">
          {error}
        </div>
      )}
      {plansError && (
        <div role="alert" className="rounded-md border border-red-800 bg-red-950 p-3 text-sm text-red-200">
          {plansError}
        </div>
      )}
      {hostsError && (
        <div role="alert" className="rounded-md border border-red-800 bg-red-950 p-3 text-sm text-red-200">
          {hostsError}
        </div>
      )}
      {auditError && (
        <div role="alert" className="rounded-md border border-red-800 bg-red-950 p-3 text-sm text-red-200">
          {auditError}
        </div>
      )}
      {notice && (
        <div
          role="status"
          aria-live="polite"
          className="rounded-md border border-emerald-700 bg-emerald-950 p-3 text-sm text-emerald-100"
        >
          {notice}
        </div>
      )}

      {canOperate && (
        <CreatePatchPlanForm
          initialHosts={hosts}
          initialHostsTotal={hostsTotal}
          onHostsLoaded={mergeDiscoveredHosts}
          onCreated={async (created) => {
            setError(null);
            setNotice(`Plan "${created.title}" creado en estado ${created.status}.`);
            if (plansOffset !== 0) {
              setPlansOffset(0);
            } else {
              await loadPlans(0, statusFilter);
            }
            await loadAuditLogs(auditOffset);
          }}
          onError={(msg) => {
            setNotice(null);
            setError(msg);
          }}
        />
      )}

      <PatchPlanQueue
        user={user}
        plans={plans}
        total={plansTotal}
        limit={PLANS_LIMIT}
        offset={plansOffset}
        statusFilter={statusFilter}
        loading={plansLoading}
        busyPlanId={busyPlanId}
        canOperate={canOperate}
        canApprove={canApprove}
        hostNameById={hostNameById}
        onChangeStatusFilter={(val) => {
          setPlansOffset(0);
          setStatusFilter(val);
        }}
        onPageChange={setPlansOffset}
        onInspectPlan={(id) => void handleInspectPlan(id)}
        onSubmitDryRun={(plan) => void handleSubmitDryRun(plan)}
        onDecision={(plan, decision, rationale, stepUp) =>
          handleDecision(plan, decision, rationale, stepUp)
        }
        onCancelPlan={(plan, rationale) => handleCancelPlan(plan, rationale)}
        onStartCanary={(planId, stepUp) => handleStartCanary(planId, stepUp)}
        onReportWave={(plan, payload) => void handleReportWave(plan, payload)}
      />

      <WormAuditTable
        auditLogs={auditLogs}
        total={auditTotal}
        limit={AUDIT_LIMIT}
        offset={auditOffset}
        loading={auditLoading}
        onPageChange={setAuditOffset}
      />

      <PatchPlanDetailDialog
        dialogRef={detailDialogRef}
        plan={detailPlan}
        loading={detailLoading}
        hostNameById={hostNameById}
        onClose={closeDetailDialog}
      />
    </div>
  );
}
