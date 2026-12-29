// SPDX-License-Identifier: GPL-3.0-only

import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, hostGridApi, setStoredToken } from "../../api/client";
import { AuthProvider } from "../../context/AuthContext";
import type { PatchPlanItem } from "../../types/api";
import { GovernancePage } from "../GovernancePage";
import { CreatePatchPlanForm } from "../governance/CreatePatchPlanForm";
import { PatchPlanDetailDialog } from "../governance/PatchPlanDetailDialog";
import { PatchPlanQueue } from "../governance/PatchPlanQueue";
import { WormAuditTable } from "../governance/WormAuditTable";

const SAMPLE_PLAN: PatchPlanItem = {
  id: "p-1",
  title: "Plan Canario OpenSSL",
  target_host_ids: ["h1"],
  packages: ["openssl"],
  canary_percent: 50,
  status: "CANARY_WAVE",
  created_by: "u-op",
  created_by_username: "op",
  created_at: "2026-12-04T20:00:00.000Z",
  updated_at: "2026-12-04T20:01:00.000Z",
  precheck: { passed: true, eligible_host_ids: ["h1"], blocked_host_ids: [] },
  policy: { canary_percent: 50, max_wave_percent: 50, safe_mode_enabled: true, max_failed_hosts: 0 },
  waves: [{ wave_number: 1, is_canary: true, host_ids: ["h1"] }],
  active_wave_number: 1,
  dry_run_report: { ok: true },
  wave_reports: [],
  approvals: [],
};

describe("GovernancePage and subcomponents", () => {
  afterEach(() => {
    setStoredToken(null);
    vi.restoreAllMocks();
  });

  it("renders GovernancePage and directly unit-tests CreatePatchPlanForm, PatchPlanQueue, PatchPlanDetailDialog, and WormAuditTable", async () => {
    setStoredToken("jwt-op");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-op",
      username: "op",
      email: "op@hostgrid.local",
      role: "operator",
      is_active: true,
    });
    vi.spyOn(hostGridApi, "listPatchPlans").mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "listHosts").mockResolvedValue({
      items: [],
      total: 0,
      limit: 20,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "listAuditLogs").mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
    });

    const user = userEvent.setup();
    const reportWaveSpy = vi.fn();
    const dialogRef = { current: null as HTMLDialogElement | null };

    render(
      <AuthProvider>
        <GovernancePage />
        <CreatePatchPlanForm
          initialHosts={[]}
          initialHostsTotal={0}
          onCreated={async () => undefined}
          onError={() => undefined}
        />
        <PatchPlanQueue
          user={{ id: "u-adm", username: "adm", email: "a@b.c", role: "admin", is_active: true }}
          plans={[SAMPLE_PLAN]}
          total={1}
          limit={25}
          offset={0}
          statusFilter=""
          loading={false}
          busyPlanId={null}
          canOperate={true}
          canApprove={true}
          hostNameById={new Map([["h1", "srv-1"]])}
          onChangeStatusFilter={() => undefined}
          onPageChange={() => undefined}
          onInspectPlan={() => undefined}
          onSubmitDryRun={() => undefined}
          onDecision={() => undefined}
          onCancelPlan={() => undefined}
          onStartCanary={() => undefined}
          onReportWave={reportWaveSpy}
        />
        <PatchPlanDetailDialog
          dialogRef={dialogRef}
          plan={SAMPLE_PLAN}
          loading={false}
          hostNameById={new Map([["h1", "srv-1"]])}
          onClose={() => undefined}
        />
        <WormAuditTable
          auditLogs={[
            {
              seq_num: 1,
              id: "aud-1",
              occurred_at: "2026-12-04T20:00:00.000Z",
              actor_id: "u1",
              actor_username: "adm",
              action: "patch_plan.created",
              resource_type: "patch_plan",
              resource_id: "p-1",
              details: { packages: ["openssl"] },
              prev_record_hash: "0".repeat(64),
              record_hash: "f".repeat(64),
            },
          ]}
          total={1}
          limit={25}
          offset={0}
          loading={false}
          onPageChange={() => undefined}
        />
      </AuthProvider>
    );

    expect(await screen.findByText(/Gobernanza de Parcheo/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Reportar Conteos Ola #1/i }));
    expect(reportWaveSpy).toHaveBeenCalledWith(SAMPLE_PLAN, {
      wave_number: 1,
      healthy_hosts: 1,
      failed_hosts: 0,
      unreachable_hosts: 0,
    });
    expect(screen.getByText("patch_plan.created")).toBeInTheDocument();
  });

  it("covers CreatePatchPlanForm validations/search, PatchPlanQueue wave/reject/cancel/blocked branches, PatchPlanDetailDialog approvals, and GovernancePage error states", async () => {
    setStoredToken("jwt-adm");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-adm",
      username: "adm",
      email: "adm@hostgrid.local",
      role: "admin",
      is_active: true,
      mfa_enabled: true,
    });
    vi.spyOn(hostGridApi, "listPatchPlans").mockRejectedValueOnce(new Error("boom"));
    vi.spyOn(hostGridApi, "listHosts").mockResolvedValue({
      items: [
        {
          id: "h1",
          hostname: "srv-alpha",
          os_family: "debian",
          os_name: "Debian",
          os_version: "12",
          kernel_version: "6.1.0",
          arch: "amd64",
          init_system: "systemd",
          connectivity_mode: "lan",
          environment: "prod",
          eol_status: "supported",
          eol_date: null,
          repo_access_ok: true,
          gpg_verified: true,
          last_hardening_index: 80,
          last_hardening_delta: 0,
          last_lynis_version: "3.1.4",
          critical_cves_count: 0,
          high_cves_count: 0,
          last_seen_at: null,
        },
      ],
      total: 1,
      limit: 20,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "listAuditLogs").mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
    });

    const user = userEvent.setup();
    const { unmount } = render(
      <AuthProvider>
        <GovernancePage />
      </AuthProvider>
    );
    expect(await screen.findByText(/Error cargando cola de gobernanza/i)).toBeInTheDocument();
    unmount();

    const onError = vi.fn();
    const onDecision = vi.fn();
    const onCancel = vi.fn();
    const onInspect = vi.fn();
    const onDryRun = vi.fn();
    const onStartCanary = vi.fn();
    const onReportWave = vi.fn();
    const onFilter = vi.fn();
    const onCloseDetail = vi.fn();
    const dialogRef = { current: null as HTMLDialogElement | null };

    const pendingPlan: PatchPlanItem = {
      ...SAMPLE_PLAN,
      id: "p-pend",
      status: "PENDING_APPROVAL",
      created_by: "u-other",
    };
    const failedPrecheckPlan: PatchPlanItem = {
      ...SAMPLE_PLAN,
      id: "p-fail",
      status: "FAILED_PRECHECK",
      precheck: { passed: false, eligible_host_ids: [], blocked_host_ids: ["h-blk"] },
    };
    const approvedPlan: PatchPlanItem = {
      ...SAMPLE_PLAN,
      id: "p-appr",
      status: "APPROVED",
      approvals: [
        {
          id: "a1",
          patch_plan_id: "p-appr",
          approver_id: "u-app",
          approver_username: "approver1",
          decision: "approved",
          rationale: "Ventana aprobada",
          decided_at: "2026-12-04T20:05:00.000Z",
        },
      ],
    };
    const dryRunPlan: PatchPlanItem = {
      ...SAMPLE_PLAN,
      id: "p-dry",
      status: "DRY_RUN_READY",
    };

    render(
      <>
        <CreatePatchPlanForm
          initialHosts={[
            {
              id: "h1",
              hostname: "srv-alpha",
              os_family: "debian",
              os_name: "Debian",
              os_version: "12",
              kernel_version: "6.1.0",
              arch: "amd64",
              init_system: "systemd",
              connectivity_mode: "lan",
              environment: "prod",
              eol_status: "supported",
              eol_date: null,
              repo_access_ok: true,
              gpg_verified: true,
              last_hardening_index: 80,
              last_hardening_delta: 0,
              last_lynis_version: "3.1.4",
              critical_cves_count: 0,
              high_cves_count: 0,
              last_seen_at: null,
            },
          ]}
          initialHostsTotal={1}
          onCreated={async () => undefined}
          onError={onError}
        />
        <PatchPlanQueue
          user={{
            id: "u-adm",
            username: "adm",
            email: "a@b.c",
            role: "admin",
            is_active: true,
            mfa_enabled: true,
          }}
          plans={[pendingPlan, failedPrecheckPlan, approvedPlan, dryRunPlan, SAMPLE_PLAN]}
          total={5}
          limit={25}
          offset={0}
          statusFilter=""
          loading={false}
          busyPlanId={null}
          canOperate={true}
          canApprove={true}
          hostNameById={new Map([["h1", "srv-1"]])}
          onChangeStatusFilter={onFilter}
          onPageChange={() => undefined}
          onInspectPlan={onInspect}
          onSubmitDryRun={onDryRun}
          onDecision={onDecision}
          onCancelPlan={onCancel}
          onStartCanary={onStartCanary}
          onReportWave={onReportWave}
        />
        <PatchPlanDetailDialog
          dialogRef={dialogRef}
          plan={approvedPlan}
          loading={false}
          hostNameById={new Map([["h1", "srv-1"]])}
          onClose={onCloseDetail}
        />
      </>
    );

    // Exercise CreatePatchPlanForm validation branches
    const submitBtn = screen.getByRole("button", { name: /Crear Plan y Ejecutar Precheck/i });
    await user.click(submitBtn);
    await user.type(screen.getByLabelText(/Título del plan/i), "Parche Seguridad");
    await user.click(submitBtn);
    await user.type(screen.getByLabelText(/Paquetes/i), "openssl");
    const canaryInput = screen.getByLabelText(/Porcentaje Oleada Canario/i);
    await user.clear(canaryInput);
    await user.type(canaryInput, "90");
    await user.click(submitBtn);
    await user.clear(canaryInput);
    await user.type(canaryInput, "10");
    const maxWaveInput = screen.getByLabelText(/Máximo por Oleada/i);
    await user.clear(maxWaveInput);
    await user.type(maxWaveInput, "0");
    await user.click(submitBtn);
    await user.clear(maxWaveInput);
    await user.type(maxWaveInput, "50");
    const maxFailedInput = screen.getByLabelText(/Máx\. hosts fallidos/i);
    await user.clear(maxFailedInput);
    await user.type(maxFailedInput, "-1");
    await user.click(submitBtn);
    await user.clear(maxFailedInput);
    await user.type(maxFailedInput, "0");
    await user.click(submitBtn);
    expect(onError).toHaveBeenCalledWith(expect.stringContaining("al menos un servidor objetivo"));

    // Select & deselect host + search hosts
    const hostCheckbox = screen.getByLabelText(/srv-alpha/i);
    await user.click(hostCheckbox);
    await user.click(hostCheckbox);
    await user.type(screen.getByLabelText(/Filtrar servidores objetivo/i), "alpha");

    // Exercise PatchPlanQueue actions
    await user.selectOptions(screen.getByLabelText(/Filtrar planes por estado/i), "APPROVED");
    expect(onFilter).toHaveBeenCalledWith("APPROVED");
    await user.click(screen.getAllByRole("button", { name: /Detalle/i })[0]!);
    expect(onInspect).toHaveBeenCalledWith("p-pend");
    await user.click(screen.getByRole("button", { name: /Registrar Dry-Run Verificado/i }));
    expect(onDryRun).toHaveBeenCalledWith(dryRunPlan);

    // Reject & Approve with Step-Up MFA
    await user.type(screen.getByPlaceholderText(/Justificación auditable para WORM/i), "Motivo rechazo");
    await user.type(screen.getByLabelText(/Código Step-Up MFA/i, { selector: "#stepup-decision-p-pend" }), "123456");
    await user.click(screen.getByRole("button", { name: /Rechazar/i }));
    expect(onDecision).toHaveBeenCalledWith(pendingPlan, "rejected", "Motivo rechazo", "123456");

    await user.type(screen.getByLabelText(/Código Step-Up MFA/i, { selector: "#stepup-exec-p-appr" }), "654321");
    await user.click(screen.getByRole("button", { name: /Iniciar Oleada Canario/i }));
    expect(onStartCanary).toHaveBeenCalledWith("p-appr", "654321");

    // Wave counts inputs & quick buttons
    const healthyIn = screen.getByLabelText(/^Saludables$/i);
    const failedIn = screen.getByLabelText(/^Fallidos$/i);
    const unreachIn = screen.getByLabelText(/^Inalcanzables$/i);
    await user.clear(healthyIn);
    await user.type(healthyIn, "2");
    await user.clear(failedIn);
    await user.type(failedIn, "1");
    await user.clear(unreachIn);
    await user.type(unreachIn, "0");
    await user.click(screen.getByRole("button", { name: /Confirmar Ola #1 Saludable/i }));
    await user.click(screen.getByRole("button", { name: /Activar Rollback Safe Mode/i }));
    expect(onReportWave).toHaveBeenCalledTimes(2);

    // Cancel plan with custom rationale
    const cancelInput = screen.getAllByPlaceholderText(/Motivo de cancelación/i)[0]!;
    await user.type(cancelInput, "Cambio de ventana");
    await user.click(screen.getAllByRole("button", { name: /Cancelar Plan/i })[0]!);
    expect(onCancel).toHaveBeenCalledWith(pendingPlan, "Cambio de ventana");

    // Detail dialog approvals & close
    expect(screen.getByText(/Historial Maker-Checker/i)).toBeInTheDocument();
    expect(screen.getAllByText(/Ventana aprobada/i).length).toBeGreaterThanOrEqual(1);
    await user.click(screen.getByRole("button", { name: /^Cerrar$/i, hidden: true }));
    expect(onCloseDetail).toHaveBeenCalledTimes(1);
  });

  it("exercises GovernancePage handler error branches, MFA guards, filter change, and detail error", async () => {
    setStoredToken("jwt-adm");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-adm",
      username: "adm",
      email: "adm@hostgrid.local",
      role: "admin",
      is_active: true,
      mfa_enabled: true,
    });
    const plans: PatchPlanItem[] = [
      { ...SAMPLE_PLAN, id: "g-dry", status: "DRY_RUN_READY" },
      { ...SAMPLE_PLAN, id: "g-pend", status: "PENDING_APPROVAL", created_by: "u-other" },
      { ...SAMPLE_PLAN, id: "g-appr", status: "APPROVED" },
      { ...SAMPLE_PLAN, id: "g-can", status: "CANARY_WAVE" },
    ];
    vi.spyOn(hostGridApi, "listPatchPlans").mockResolvedValue({
      items: plans,
      total: plans.length,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "listHosts").mockResolvedValue({
      items: [],
      total: 0,
      limit: 20,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "listAuditLogs").mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "getPatchPlan").mockRejectedValueOnce(new Error("detail fail"));
    vi.spyOn(hostGridApi, "submitPatchDryRun").mockRejectedValueOnce(new Error("dry fail"));
    vi.spyOn(hostGridApi, "decidePatchPlan").mockRejectedValueOnce(new Error("decide fail"));
    vi.spyOn(hostGridApi, "cancelPatchPlan").mockRejectedValueOnce(new Error("cancel fail"));
    vi.spyOn(hostGridApi, "startCanaryExecution").mockRejectedValueOnce(new Error("canary fail"));
    vi.spyOn(hostGridApi, "reportWaveHealth").mockRejectedValueOnce(new Error("wave fail"));

    const user = userEvent.setup();
    render(
      <AuthProvider>
        <GovernancePage />
      </AuthProvider>
    );

    expect(await screen.findAllByRole("button", { name: /Detalle/i })).toHaveLength(4);
    await user.click(screen.getAllByRole("button", { name: /Detalle/i })[0]!);
    expect(await screen.findByText(/Error consultando detalle del plan/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Registrar Dry-Run Verificado/i }));
    expect(await screen.findByText(/Error registrando simulación Dry-Run/i)).toBeInTheDocument();

    // Short rationale guard, missing MFA guard, then API error on decidePatchPlan
    await user.click(screen.getByRole("button", { name: /Aprobar Plan/i }));
    expect(await screen.findByText(/mínimo 3 caracteres/i)).toBeInTheDocument();
    await user.type(screen.getByPlaceholderText(/Justificación auditable para WORM/i), "Aprobado ok");
    await user.click(screen.getByRole("button", { name: /Aprobar Plan/i }));
    expect(await screen.findByText(/ingresa el código Step-Up TOTP para confirmar la decisión/i)).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Código Step-Up MFA/i, { selector: "#stepup-decision-g-pend" }), "123456");
    await user.click(screen.getByRole("button", { name: /Aprobar Plan/i }));
    expect(await screen.findByText(/Error registrando decisión Maker-Checker/i)).toBeInTheDocument();

    // Missing MFA guard + API error on startCanaryExecution
    await user.click(screen.getByRole("button", { name: /Iniciar Oleada Canario/i }));
    expect(await screen.findByText(/ingresa el código Step-Up TOTP para iniciar la oleada canario/i)).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Código Step-Up MFA/i, { selector: "#stepup-exec-g-appr" }), "123456");
    await user.click(screen.getByRole("button", { name: /Iniciar Oleada Canario/i }));
    expect(await screen.findByText(/Error iniciando oleada canario/i)).toBeInTheDocument();

    // Wave report error + cancel error + status filter + refresh button
    await user.click(screen.getByRole("button", { name: /Confirmar Ola #1 Saludable/i }));
    expect(await screen.findByText(/Error reportando salud de la oleada/i)).toBeInTheDocument();
    await user.click(screen.getAllByRole("button", { name: /Cancelar Plan/i })[0]!);
    expect(await screen.findByText(/Error cancelando plan de parcheo/i)).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText(/Filtrar planes por estado/i), "COMPLETED");
    await user.click(screen.getByRole("button", { name: /Actualizar/i }));
  });

  it("covers GovernancePage ApiError handler branches, missing list fallbacks, and PatchPlanQueue/WormAuditTable edge shapes", async () => {
    setStoredToken("jwt-adm-2");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-adm",
      username: "adm",
      email: "adm@hostgrid.local",
      role: "admin",
      is_active: true,
      mfa_enabled: false,
    });
    const plans: PatchPlanItem[] = [
      { ...SAMPLE_PLAN, id: "a-dry", status: "DRY_RUN_READY" },
      { ...SAMPLE_PLAN, id: "a-pend", status: "PENDING_APPROVAL", created_by: "u-other" },
      { ...SAMPLE_PLAN, id: "a-appr", status: "APPROVED" },
      {
        ...SAMPLE_PLAN,
        id: "a-roll",
        status: "ROLLOUT_IN_PROGRESS",
        active_wave_number: null,
        waves: [{ wave_number: 2, is_canary: false, host_ids: ["h1"] }],
        policy: { safe_mode_enabled: false },
      },
      { ...SAMPLE_PLAN, id: "a-unk", status: "UNKNOWN_STATUS" as never, waves: [] },
    ];
    vi.spyOn(hostGridApi, "listPatchPlans")
      .mockRejectedValueOnce(new ApiError(500, "Cola API error"))
      .mockResolvedValueOnce({ items: undefined as never, total: undefined as never, limit: 25, offset: 0 })
      .mockResolvedValue({ items: plans, total: plans.length, limit: 25, offset: 0 });
    vi.spyOn(hostGridApi, "listHosts")
      .mockResolvedValueOnce({ items: [], total: 0, limit: 20, offset: 0 })
      .mockResolvedValueOnce({ items: undefined as never, total: undefined as never, limit: 20, offset: 0 })
      .mockResolvedValue({ items: [], total: 0, limit: 20, offset: 0 });
    vi.spyOn(hostGridApi, "listAuditLogs")
      .mockResolvedValueOnce({ items: [], total: 0, limit: 25, offset: 0 })
      .mockResolvedValueOnce({ items: undefined as never, total: undefined as never, limit: 25, offset: 0 })
      .mockResolvedValue({
        items: [
          {
            seq_num: 2,
            id: "aud-2",
            occurred_at: "2026-12-04T20:00:00.000Z",
            actor_id: "u1",
            actor_username: "adm",
            action: "auth.login",
            resource_type: "user",
            resource_id: "u1",
            details: undefined as never,
            prev_record_hash: "0".repeat(64),
            record_hash: "e".repeat(64),
          },
        ],
        total: 1,
        limit: 25,
        offset: 0,
      });
    vi.spyOn(hostGridApi, "getPatchPlan").mockRejectedValueOnce(new ApiError(404, "Plan no hallado"));
    vi.spyOn(hostGridApi, "submitPatchDryRun").mockRejectedValueOnce(new ApiError(400, "Dry-run API fail"));
    vi.spyOn(hostGridApi, "decidePatchPlan").mockRejectedValueOnce(new ApiError(403, "Decision API fail"));
    vi.spyOn(hostGridApi, "cancelPatchPlan").mockRejectedValueOnce(new ApiError(409, "Cancel API fail"));
    vi.spyOn(hostGridApi, "startCanaryExecution").mockRejectedValueOnce(new ApiError(409, "Canary API fail"));
    vi.spyOn(hostGridApi, "reportWaveHealth").mockRejectedValueOnce(new ApiError(400, "Wave API fail"));

    const user = userEvent.setup();
    render(
      <AuthProvider>
        <GovernancePage />
      </AuthProvider>
    );

    expect(await screen.findByText(/Cola API error/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Actualizar/i }));
    expect(await screen.findByText(/No existen planes de parcheo todavía/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Actualizar/i }));

    expect(await screen.findAllByRole("button", { name: /Detalle/i })).toHaveLength(5);
    expect(screen.getByText(/Safe Mode:\s*OFF/i)).toBeInTheDocument();
    expect(screen.getByText(/Ola 2:\s*1 host\(s\)/i)).toBeInTheDocument();

    await user.click(screen.getAllByRole("button", { name: /Detalle/i })[0]!);
    expect(await screen.findByText(/Plan no hallado/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Registrar Dry-Run Verificado/i }));
    expect(await screen.findByText(/Dry-run API fail/i)).toBeInTheDocument();

    // Reject without typing rationale first (hits empty rationale/stepUp nullish defaults) then with rationale
    await user.click(screen.getByRole("button", { name: /Rechazar/i }));
    expect(await screen.findByText(/mínimo 3 caracteres/i)).toBeInTheDocument();
    await user.type(screen.getByPlaceholderText(/Justificación auditable para WORM/i), "Rechazo API");
    await user.click(screen.getByRole("button", { name: /Rechazar/i }));
    expect(await screen.findByText(/Decision API fail/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Iniciar Oleada Canario/i }));
    expect(await screen.findByText(/Canary API fail/i)).toBeInTheDocument();

    // Clear healthy input to trigger Number("") || 0 fallback on active_wave_number=null plan
    const healthyIn = screen.getByLabelText(/^Saludables$/i);
    await user.clear(healthyIn);
    await user.click(screen.getByRole("button", { name: /Reportar Conteos Ola #1/i }));
    expect(await screen.findByText(/Wave API fail/i)).toBeInTheDocument();

    await user.click(screen.getAllByRole("button", { name: /Cancelar Plan/i })[0]!);
    expect(await screen.findByText(/Cancel API fail/i)).toBeInTheDocument();
  });
});
