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

export function GovernancePage() {
  const { user } = useAuth();
  const canOperate = user?.role === "operator" || user?.role === "admin";
  const canApprove = user?.role === "approver" || user?.role === "admin";

  const [plans, setPlans] = useState<readonly PatchPlanItem[]>([]);
  const [plansTotal, setPlansTotal] = useState(0);
  const [plansOffset, setPlansOffset] = useState(0);
  const [statusFilter, setStatusFilter] = useState("");

  const [hosts, setHosts] = useState<readonly HostListItem[]>([]);
  const [hostsTotal, setHostsTotal] = useState(0);

  const [auditLogs, setAuditLogs] = useState<readonly AuditLogItem[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditOffset, setAuditOffset] = useState(0);

  const [loading, setLoading] = useState(true);
  const [busyPlanId, setBusyPlanId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const detailDialogRef = useRef<HTMLDialogElement | null>(null);
  const [detailPlan, setDetailPlan] = useState<PatchPlanItem | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const hostNameById = new Map(hosts.map((h) => [h.id, h.hostname]));

  const loadAll = useCallback(
    async (pOffset = plansOffset, pStatus = statusFilter, aOffset = auditOffset) => {
      setLoading(true);
      setError(null);
      try {
        const [plansRes, hostsRes, auditRes] = await Promise.all([
          hostGridApi.listPatchPlans(pStatus || undefined, PLANS_LIMIT, pOffset),
          hostGridApi.listHosts({}, { limit: 20, offset: 0 }),
          hostGridApi.listAuditLogs(AUDIT_LIMIT, aOffset),
        ]);
        setPlans(plansRes.items ?? []);
        setPlansTotal(plansRes.total ?? (plansRes.items ?? []).length);
        setHosts(hostsRes.items ?? []);
        setHostsTotal(hostsRes.total ?? (hostsRes.items ?? []).length);
        setAuditLogs(auditRes.items ?? []);
        setAuditTotal(auditRes.total ?? (auditRes.items ?? []).length);
      } catch (err) {
        setError(err instanceof ApiError ? err.detail : "Error cargando cola de gobernanza.");
      } finally {
        setLoading(false);
      }
    },
    [plansOffset, statusFilter, auditOffset]
  );

  useEffect(() => {
    void loadAll(plansOffset, statusFilter, auditOffset);
  }, [loadAll, plansOffset, statusFilter, auditOffset]);

  const handleInspectPlan = async (planId: string) => {
    setDetailPlan(null);
    setDetailLoading(true);
    openModalDialog(detailDialogRef.current);
    try {
      const full = await hostGridApi.getPatchPlan(planId);
      setDetailPlan(full);
    } catch (err) {
      closeModalDialog(detailDialogRef.current);
      setError(err instanceof ApiError ? err.detail : "Error consultando detalle del plan.");
    } finally {
      setDetailLoading(false);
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
      await loadAll();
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
  ) => {
    const rationale = rawRationale.trim();
    if (rationale.length < 3) {
      setError("Ingresa una justificación auditable (mínimo 3 caracteres) para decidir el plan.");
      return;
    }
    const stepUpCode = rawStepUp.trim();
    if (user?.mfa_enabled && !stepUpCode) {
      setError(
        "Tu cuenta tiene MFA activo: ingresa el código Step-Up TOTP para confirmar la decisión."
      );
      return;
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
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Error registrando decisión Maker-Checker.");
    } finally {
      setBusyPlanId(null);
    }
  };

  const handleCancelPlan = async (plan: PatchPlanItem, rationale: string) => {
    setBusyPlanId(plan.id);
    setError(null);
    setNotice(null);
    try {
      const updated = await hostGridApi.cancelPatchPlan(plan.id, rationale);
      setNotice(`Plan "${updated.title}" cancelado (${updated.status}).`);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Error cancelando plan de parcheo.");
    } finally {
      setBusyPlanId(null);
    }
  };

  const handleStartCanary = async (planId: string, rawStepUp: string) => {
    const stepUpCode = rawStepUp.trim();
    if (user?.mfa_enabled && !stepUpCode) {
      setError(
        "Tu cuenta tiene MFA activo: ingresa el código Step-Up TOTP para iniciar la oleada canario."
      );
      return;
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
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Error iniciando oleada canario.");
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
      await loadAll();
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
          onClick={() => void loadAll()}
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
          onCreated={async (created) => {
            setError(null);
            setNotice(`Plan "${created.title}" creado en estado ${created.status}.`);
            await loadAll(0, statusFilter, auditOffset);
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
        loading={loading}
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
          void handleDecision(plan, decision, rationale, stepUp)
        }
        onCancelPlan={(plan, rationale) => void handleCancelPlan(plan, rationale)}
        onStartCanary={(planId, stepUp) => void handleStartCanary(planId, stepUp)}
        onReportWave={(plan, payload) => void handleReportWave(plan, payload)}
      />

      <WormAuditTable
        auditLogs={auditLogs}
        total={auditTotal}
        limit={AUDIT_LIMIT}
        offset={auditOffset}
        loading={loading}
        onPageChange={setAuditOffset}
      />

      <PatchPlanDetailDialog
        dialogRef={detailDialogRef}
        plan={detailPlan}
        loading={detailLoading}
        hostNameById={hostNameById}
        onClose={() => closeModalDialog(detailDialogRef.current)}
      />
    </div>
  );
}
