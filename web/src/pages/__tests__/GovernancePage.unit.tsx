// SPDX-License-Identifier: GPL-3.0-only

import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, hostGridApi, setStoredToken } from "../../api/client";
import { AuthProvider } from "../../context/AuthContext";
import type { HostListItem, PatchPlanItem } from "../../types/api";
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
          onDecision={async () => true}
          onCancelPlan={async () => true}
          onStartCanary={async () => true}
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
    const onDecision = vi.fn().mockResolvedValue(true);
    const onCancel = vi.fn().mockResolvedValue(true);
    const onInspect = vi.fn();
    const onDryRun = vi.fn();
    const onStartCanary = vi.fn().mockResolvedValue(true);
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

  it("M-09/M-11/M-13/M-14: validates fieldset group name, host-search error alert, decoupled loaders, page-2 plan creation reset, all 13 statuses, Step-Up preservation on failure, and short cancel validation", async () => {
    const user = userEvent.setup({ delay: null });

    // 1. M-09 & M-11: CreatePatchPlanForm <fieldset> accessible name & host-search error alert
    const searchHostsSpy = vi
      .spyOn(hostGridApi, "listHosts")
      .mockRejectedValueOnce(new ApiError(503, "Búsqueda hosts 503"))
      .mockRejectedValueOnce(new Error("raw search err"));
    const rForm = render(
      <CreatePatchPlanForm
        initialHosts={[]}
        initialHostsTotal={0}
        onCreated={async () => undefined}
        onError={() => undefined}
      />
    );
    const groupEl = screen.getByRole("group", { name: /Servidores objetivo/i });
    expect(groupEl.tagName).toBe("FIELDSET");

    const hostSearchInput = screen.getByLabelText(/Filtrar servidores objetivo/i);
    await user.type(hostSearchInput, "srv-err");
    expect(await screen.findByText(/Búsqueda hosts 503/i)).toBeInTheDocument();
    await user.clear(hostSearchInput);
    await user.type(hostSearchInput, "srv-raw");
    expect(await screen.findByText(/Error buscando servidores objetivo/i)).toBeInTheDocument();
    expect(searchHostsSpy).toHaveBeenCalledTimes(2);

    let searchAbortSig: AbortSignal | undefined;
    searchHostsSpy.mockImplementationOnce((_f, opts) => {
      searchAbortSig = opts?.signal;
      return new Promise((_res, rej) => {
        opts?.signal?.addEventListener("abort", () =>
          rej(new DOMException("Aborted", "AbortError"))
        );
      });
    });
    await user.clear(hostSearchInput);
    await user.type(hostSearchInput, "srv-abort");
    await waitFor(() => expect(searchAbortSig).toBeDefined());
    rForm.unmount();
    expect(searchAbortSig?.aborted).toBe(true);

    // 2. M-14: PatchPlanQueue exposes all 13 PatchPlanStatus options, preserves Step-Up/rationale on failure, clears only on success, and rejects 1-2 char cancel rationale
    const pendingPlan: PatchPlanItem = {
      ...SAMPLE_PLAN,
      id: "p-m14-pend",
      status: "PENDING_APPROVAL",
      created_by: "u-other",
    };
    const approvedPlan: PatchPlanItem = {
      ...SAMPLE_PLAN,
      id: "p-m14-appr",
      status: "APPROVED",
    };
    const decisionMock = vi.fn().mockResolvedValueOnce(false).mockResolvedValueOnce(true);
    const canaryMock = vi.fn().mockResolvedValueOnce(false).mockResolvedValueOnce(true);
    const cancelMock = vi.fn().mockResolvedValueOnce(false).mockResolvedValueOnce(true);

    const rQueue = render(
      <PatchPlanQueue
        user={{
          id: "u-adm",
          username: "adm",
          email: "a@b.c",
          role: "admin",
          is_active: true,
          mfa_enabled: true,
        }}
        plans={[pendingPlan, approvedPlan]}
        total={2}
        limit={25}
        offset={0}
        statusFilter=""
        loading={false}
        busyPlanId={null}
        canOperate={true}
        canApprove={true}
        hostNameById={new Map()}
        onChangeStatusFilter={() => undefined}
        onPageChange={() => undefined}
        onInspectPlan={() => undefined}
        onSubmitDryRun={() => undefined}
        onDecision={decisionMock}
        onCancelPlan={cancelMock}
        onStartCanary={canaryMock}
        onReportWave={() => undefined}
      />
    );

    const statusSelect = screen.getByLabelText(/Filtrar planes por estado/i);
    const optionValues = Array.from(statusSelect.querySelectorAll("option")).map((o) => o.value);
    expect(optionValues).toEqual([
      "",
      "DRAFT",
      "REPO_PRECHECK",
      "FAILED_PRECHECK",
      "DRY_RUN_READY",
      "FAILED_DRY_RUN",
      "PENDING_APPROVAL",
      "APPROVED",
      "REJECTED",
      "CANCELLED",
      "CANARY_WAVE",
      "ROLLOUT_IN_PROGRESS",
      "COMPLETED",
      "ROLLED_BACK",
    ]);

    // Decision failure preserves Step-Up code & rationale; decision success clears both
    const ratIn = screen.getByPlaceholderText(/Justificación auditable para WORM/i);
    const decStepUpIn = screen.getByLabelText(/Código Step-Up MFA/i, {
      selector: "#stepup-decision-p-m14-pend",
    });
    await user.type(ratIn, "ab");
    await user.type(decStepUpIn, "123456");
    await user.click(screen.getByRole("button", { name: /Aprobar Plan/i }));
    await waitFor(() => expect(decisionMock).toHaveBeenCalledTimes(1));
    expect(decStepUpIn).toHaveValue("123456");
    expect(ratIn).toHaveValue("ab");

    await user.type(ratIn, "cdef");
    await user.click(screen.getByRole("button", { name: /Aprobar Plan/i }));
    await waitFor(() => expect(decStepUpIn).toHaveValue(""));
    expect(ratIn).toHaveValue("");

    // Canary failure preserves Step-Up code; success clears it
    const execStepUpIn = screen.getByLabelText(/Código Step-Up MFA/i, {
      selector: "#stepup-exec-p-m14-appr",
    });
    await user.type(execStepUpIn, "654321");
    await user.click(screen.getByRole("button", { name: /Iniciar Oleada Canario/i }));
    await waitFor(() => expect(canaryMock).toHaveBeenCalledTimes(1));
    expect(execStepUpIn).toHaveValue("654321");
    await user.click(screen.getByRole("button", { name: /Iniciar Oleada Canario/i }));
    await waitFor(() => expect(execStepUpIn).toHaveValue(""));

    // Non-empty short cancel rationale (<3 chars) rejected client-side without calling onCancelPlan
    const cancelIn = screen.getAllByPlaceholderText(/Motivo de cancelación/i)[0]!;
    await user.type(cancelIn, "no");
    await user.click(screen.getAllByRole("button", { name: /Cancelar Plan/i })[0]!);
    expect(await screen.findByText(/al menos 3 caracteres/i)).toBeInTheDocument();
    expect(cancelMock).not.toHaveBeenCalled();
    expect(cancelIn).toHaveValue("no");

    // Valid cancel rationale preserved on failure (false), cleared on success (true)
    await user.type(cancelIn, " cambio");
    await user.click(screen.getAllByRole("button", { name: /Cancelar Plan/i })[0]!);
    await waitFor(() => expect(cancelMock).toHaveBeenCalledTimes(1));
    expect(cancelIn).toHaveValue("no cambio");
    await user.click(screen.getAllByRole("button", { name: /Cancelar Plan/i })[0]!);
    await waitFor(() => expect(cancelIn).toHaveValue(""));
    rQueue.unmount();

    // 3. M-13: GovernancePage decoupled loaders (audit pagination doesn't refetch plans/hosts), limit=100 hosts, independent error alerts, discovered hosts merge, and onCreated resets plansOffset from page 2 to 0
    setStoredToken("jwt-adm-m13");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-adm",
      username: "adm",
      email: "adm@hostgrid.local",
      role: "admin",
      is_active: true,
      mfa_enabled: false,
    });
    const planPage1: PatchPlanItem = {
      ...SAMPLE_PLAN,
      id: "p-page1",
      title: "Plan P1",
      status: "FAILED_PRECHECK",
      precheck: { passed: false, eligible_host_ids: [], blocked_host_ids: ["h-discovered-150"] },
    };
    const planPage2: PatchPlanItem = {
      ...SAMPLE_PLAN,
      id: "p-page2",
      title: "Plan P2",
      status: "APPROVED",
    };
    const plansSpy = vi
      .spyOn(hostGridApi, "listPatchPlans")
      .mockResolvedValueOnce({ items: [planPage1], total: 26, limit: 25, offset: 0 })
      .mockResolvedValueOnce({ items: [planPage2], total: 26, limit: 25, offset: 25 })
      .mockResolvedValue({ items: [planPage1], total: 27, limit: 25, offset: 0 });
    const hostsSpy = vi
      .spyOn(hostGridApi, "listHosts")
      .mockResolvedValueOnce({ items: [], total: 0, limit: 100, offset: 0 })
      .mockResolvedValueOnce({
        items: [
          {
            id: "h-discovered-150",
            hostname: "srv-discovered-150.internal",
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
    const auditSpy = vi
      .spyOn(hostGridApi, "listAuditLogs")
      .mockResolvedValueOnce({
        items: [
          {
            seq_num: 1,
            id: "aud-p1",
            occurred_at: "2026-12-29T20:00:00.000Z",
            actor_id: "u1",
            actor_username: "adm",
            action: "auth.login",
            resource_type: "user",
            resource_id: "u1",
            details: {},
            prev_record_hash: "0".repeat(64),
            record_hash: "a".repeat(64),
          },
        ],
        total: 30,
        limit: 25,
        offset: 0,
      })
      .mockResolvedValue({ items: [], total: 30, limit: 25, offset: 25 });
    vi.spyOn(hostGridApi, "createPatchPlan").mockResolvedValueOnce({
      ...SAMPLE_PLAN,
      id: "p-created-27",
      title: "Nuevo Plan P1",
      status: "DRY_RUN_READY",
    });

    const rGov = render(
      <AuthProvider>
        <GovernancePage />
      </AuthProvider>
    );

    expect(await screen.findByText("Plan P1")).toBeInTheDocument();
    expect(hostsSpy).toHaveBeenCalledWith({}, expect.objectContaining({ limit: 100, offset: 0 }));

    // Search for host #150 in CreatePatchPlanForm -> merges into hostNameById so FAILED_PRECHECK resolves its hostname!
    await user.type(screen.getByLabelText(/Filtrar servidores objetivo/i), "srv-discovered-150");
    expect(await screen.findAllByText(/srv-discovered-150\.internal/i)).toHaveLength(2);

    // Paginating WORM audit logs MUST NOT re-fetch plans or hosts
    const plansCountBeforeAudit = plansSpy.mock.calls.length;
    const hostsCountBeforeAudit = hostsSpy.mock.calls.length;
    const auditDetails = screen.getByText(/Bitácora Inmutable WORM/i).closest("details") as HTMLDetailsElement;
    auditDetails.open = true;
    const nextButtons = screen.getAllByRole("button", { name: "Siguiente" });
    await user.click(nextButtons.at(-1)!);
    await waitFor(() => expect(auditSpy).toHaveBeenCalledWith(25, 25, expect.any(AbortSignal)));
    expect(plansSpy).toHaveBeenCalledTimes(plansCountBeforeAudit);
    expect(hostsSpy).toHaveBeenCalledTimes(hostsCountBeforeAudit);

    // Navigate plans to page 2 (offset=25), then create a new plan -> resets plansOffset back to 0!
    await user.click(nextButtons[0]!);
    expect(await screen.findByText("Plan P2")).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Título del plan/i), "Nuevo Plan P1");
    await user.type(screen.getByLabelText(/Paquetes/i), "openssl");
    await user.click(screen.getByRole("checkbox", { name: /srv-discovered-150\.internal/i }));
    await user.click(screen.getByRole("button", { name: /Crear Plan y Ejecutar Precheck/i }));
    await waitFor(() =>
      expect(plansSpy).toHaveBeenLastCalledWith(undefined, 25, 0, expect.any(AbortSignal))
    );
    rGov.unmount();

    // Independent hostsError & auditError alerts (both ApiError and generic Error) + unmount abort
    vi.spyOn(hostGridApi, "listPatchPlans").mockResolvedValue({ items: [], total: 0, limit: 25, offset: 0 });
    vi.spyOn(hostGridApi, "listHosts")
      .mockRejectedValueOnce(new ApiError(500, "Hosts gov 500"))
      .mockRejectedValueOnce(new Error("raw hosts gov"));
    vi.spyOn(hostGridApi, "listAuditLogs")
      .mockRejectedValueOnce(new ApiError(500, "Audit gov 500"))
      .mockRejectedValueOnce(new Error("raw audit gov"));

    const rErrs = render(
      <AuthProvider>
        <GovernancePage />
      </AuthProvider>
    );
    expect(await screen.findByText(/Hosts gov 500/i)).toBeInTheDocument();
    expect(await screen.findByText(/Audit gov 500/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Actualizar/i }));
    expect(await screen.findByText(/Error cargando servidores para gobernanza/i)).toBeInTheDocument();
    expect(await screen.findByText(/Error cargando bitácora WORM/i)).toBeInTheDocument();
    rErrs.unmount();

    // Unmount abort across all 3 decoupled loaders
    const abortSigs: AbortSignal[] = [];
    vi.spyOn(hostGridApi, "listPatchPlans").mockImplementationOnce((_s, _l, _o, sig) => {
      if (sig) abortSigs.push(sig);
      return new Promise((_res, rej) => {
        sig?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
      });
    });
    vi.spyOn(hostGridApi, "listHosts").mockImplementationOnce((_f, opts) => {
      if (opts?.signal) abortSigs.push(opts.signal);
      return new Promise((_res, rej) => {
        opts?.signal?.addEventListener("abort", () =>
          rej(new DOMException("Aborted", "AbortError"))
        );
      });
    });
    vi.spyOn(hostGridApi, "listAuditLogs").mockImplementationOnce((_l, _o, sig) => {
      if (sig) abortSigs.push(sig);
      return new Promise((_res, rej) => {
        sig?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
      });
    });
    const rAborts = render(
      <AuthProvider>
        <GovernancePage />
      </AuthProvider>
    );
    await waitFor(() => expect(abortSigs).toHaveLength(3));
    rAborts.unmount();
    expect(abortSigs.every((s) => s.aborted)).toBe(true);
  });

  it("slices CreatePatchPlanForm Page 1 to 20 hosts, paginates Page 2 with offset=20, and preserves Page 1 selections across pages", async () => {
    const user = userEvent.setup({ delay: null });
    const makeHost = (idx: number): HostListItem => ({
      id: `h-${String(idx).padStart(2, "0")}`,
      hostname: `srv-${String(idx).padStart(2, "0")}.internal`,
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
      last_hardening_index: 82,
      last_hardening_delta: 0,
      last_lynis_version: "3.1.4",
      critical_cves_count: 0,
      high_cves_count: 0,
      last_seen_at: null,
    });
    const allHosts = Array.from({ length: 25 }, (_, i) => makeHost(i + 1));
    const listHostsSpy = vi.spyOn(hostGridApi, "listHosts").mockResolvedValueOnce({
      items: allHosts.slice(20, 25),
      total: 25,
      limit: 20,
      offset: 20,
    });

    render(
      <CreatePatchPlanForm
        initialHosts={allHosts}
        initialHostsTotal={25}
        onCreated={async () => undefined}
        onError={() => undefined}
      />
    );

    const group = screen.getByRole("group", { name: /Servidores objetivo/i });
    expect(within(group).getAllByRole("checkbox")).toHaveLength(20);
    expect(within(group).getByLabelText(/srv-01\.internal/i)).toBeInTheDocument();
    expect(within(group).getByLabelText(/srv-20\.internal/i)).toBeInTheDocument();
    expect(within(group).queryByLabelText(/srv-21\.internal/i)).not.toBeInTheDocument();

    await user.click(within(group).getByLabelText(/srv-01\.internal/i));
    await user.click(within(group).getByLabelText(/srv-20\.internal/i));
    expect(within(group).getByLabelText(/srv-01\.internal/i)).toBeChecked();
    expect(within(group).getByLabelText(/srv-20\.internal/i)).toBeChecked();

    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    await waitFor(() =>
      expect(listHostsSpy).toHaveBeenCalledWith(
        { search: undefined },
        expect.objectContaining({ limit: 20, offset: 20, signal: expect.any(AbortSignal) })
      )
    );
    await waitFor(() => expect(within(group).getAllByRole("checkbox")).toHaveLength(5));
    expect(within(group).getByLabelText(/srv-21\.internal/i)).toBeInTheDocument();
    await user.click(within(group).getByLabelText(/srv-21\.internal/i));
    expect(within(group).getByLabelText(/srv-21\.internal/i)).toBeChecked();

    await user.click(screen.getByRole("button", { name: "Anterior" }));
    await waitFor(() => expect(within(group).getAllByRole("checkbox")).toHaveLength(20));
    expect(listHostsSpy).toHaveBeenCalledTimes(1);
    expect(within(group).getByLabelText(/srv-01\.internal/i)).toBeChecked();
    expect(within(group).getByLabelText(/srv-20\.internal/i)).toBeChecked();
  });

  it("aborts superseded/closed/unmounted getPatchPlan requests so stale responses or errors never corrupt or close Plan B", async () => {
    const user = userEvent.setup({ delay: null });
    setStoredToken("jwt-adm-detail-race");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-adm",
      username: "adm",
      email: "adm@hostgrid.local",
      role: "admin",
      is_active: true,
      mfa_enabled: false,
    });
    const planA: PatchPlanItem = {
      ...SAMPLE_PLAN,
      id: "p-race-a",
      title: "Plan Alfa",
      packages: ["openssl-alfa"],
    };
    const planB: PatchPlanItem = {
      ...SAMPLE_PLAN,
      id: "p-race-b",
      title: "Plan Beta",
      packages: ["nginx-beta"],
    };
    vi.spyOn(hostGridApi, "listPatchPlans").mockResolvedValue({
      items: [planA, planB],
      total: 2,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "listHosts").mockResolvedValue({
      items: [],
      total: 0,
      limit: 100,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "listAuditLogs").mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
    });

    let sig1: AbortSignal | undefined;
    let reject1: ((reason?: unknown) => void) | undefined;
    let sig2: AbortSignal | undefined;
    let resolve2: ((val: PatchPlanItem) => void) | undefined;
    let sig3: AbortSignal | undefined;
    let sig4: AbortSignal | undefined;

    vi.spyOn(hostGridApi, "getPatchPlan")
      .mockImplementationOnce((_id, signal) => {
        sig1 = signal;
        return new Promise<PatchPlanItem>((_res, rej) => {
          reject1 = rej;
        });
      })
      .mockImplementationOnce((_id, signal) => {
        sig2 = signal;
        return new Promise<PatchPlanItem>((res) => {
          resolve2 = res;
        });
      })
      .mockImplementationOnce((_id, signal) => {
        sig3 = signal;
        return Promise.resolve(planB);
      })
      .mockImplementationOnce((_id, signal) => {
        sig4 = signal;
        return new Promise<PatchPlanItem>(() => undefined);
      });

    const { unmount } = render(
      <AuthProvider>
        <GovernancePage />
      </AuthProvider>
    );

    expect(await screen.findByText("Plan Alfa")).toBeInTheDocument();
    const dialog = document.querySelector("dialog");
    expect(dialog).not.toBeNull();

    // 1. Close modal while Plan A is in-flight -> aborts sig1 and ignores late rejection
    await user.click(screen.getByRole("button", { name: "Ver detalle de Plan Alfa" }));
    await waitFor(() => expect(sig1).toBeDefined());
    expect(dialog).toHaveAttribute("open", "");
    await user.click(screen.getByRole("button", { name: /^Cerrar$/i, hidden: true }));
    expect(sig1?.aborted).toBe(true);
    expect(dialog).not.toHaveAttribute("open");
    await act(async () => {
      reject1?.(new DOMException("Aborted", "AbortError"));
      await Promise.resolve();
    });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();

    // 2. Overlapping Plan A (slow, resolves late) -> Plan B (fast) aborts Plan A; Plan B stays open with Plan B content
    await user.click(screen.getByRole("button", { name: "Ver detalle de Plan Alfa" }));
    await waitFor(() => expect(sig2).toBeDefined());
    await user.click(screen.getByRole("button", { name: "Ver detalle de Plan Beta" }));
    await waitFor(() => expect(sig3).toBeDefined());
    expect(sig2?.aborted).toBe(true);
    expect(sig3?.aborted).toBe(false);

    expect(await screen.findByText("Detalle de Plan: Plan Beta")).toBeInTheDocument();
    expect(dialog).toHaveAttribute("open", "");

    await act(async () => {
      resolve2?.({ ...planA, title: "Plan Alfa Obsoleto", packages: ["openssl-stale"] });
      await Promise.resolve();
    });
    expect(dialog).toHaveAttribute("open", "");
    expect(screen.getByText("Detalle de Plan: Plan Beta")).toBeInTheDocument();
    expect(screen.queryByText(/Plan Alfa Obsoleto/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();

    // Close settled dialog cleanly (detailAbortRef already cleared in finally)
    await user.click(screen.getByRole("button", { name: /^Cerrar$/i, hidden: true }));
    expect(dialog).not.toHaveAttribute("open");

    // 3. Unmount while Plan A is in-flight aborts sig4
    await user.click(screen.getByRole("button", { name: "Ver detalle de Plan Alfa" }));
    await waitFor(() => expect(sig4).toBeDefined());
    unmount();
    expect(sig4?.aborted).toBe(true);
  });

  it("isolates custom waveCounts per wave number and conserves waveCount in triggerQuickWave when max_failed_hosts >= waveCount", async () => {
    const user = userEvent.setup({ delay: null });
    const onReportWave = vi.fn();

    const wave1Plan: PatchPlanItem = {
      ...SAMPLE_PLAN,
      id: "p-wave-iso",
      status: "CANARY_WAVE",
      active_wave_number: 1,
      waves: [
        { wave_number: 1, is_canary: true, host_ids: ["h1"] },
        { wave_number: 2, is_canary: false, host_ids: ["h2", "h3", "h4"] },
      ],
    };
    const wave2Plan: PatchPlanItem = {
      ...wave1Plan,
      status: "ROLLOUT_IN_PROGRESS",
      active_wave_number: 2,
    };

    const baseProps = {
      user: { id: "u-adm", username: "adm", email: "a@b.c", role: "admin" as const, is_active: true },
      total: 1,
      limit: 25,
      offset: 0,
      statusFilter: "",
      loading: false,
      busyPlanId: null,
      canOperate: true,
      canApprove: true,
      hostNameById: new Map<string, string>(),
      onChangeStatusFilter: () => undefined,
      onPageChange: () => undefined,
      onInspectPlan: () => undefined,
      onSubmitDryRun: () => undefined,
      onDecision: async () => true,
      onCancelPlan: async () => true,
      onStartCanary: async () => true,
      onReportWave,
    };

    const { rerender } = render(<PatchPlanQueue {...baseProps} plans={[wave1Plan]} />);

    // Customize Wave 1 counts
    const healthyIn = screen.getByLabelText(/^Saludables$/i);
    const failedIn = screen.getByLabelText(/^Fallidos$/i);
    const unreachIn = screen.getByLabelText(/^Inalcanzables$/i);
    await user.clear(healthyIn);
    await user.type(healthyIn, "0");
    await user.clear(failedIn);
    await user.type(failedIn, "1");
    await user.clear(unreachIn);
    await user.type(unreachIn, "0");

    // Advance to Wave 2 -> defaults cleanly to Wave 2 host count (3), zero leak from Wave 1
    rerender(<PatchPlanQueue {...baseProps} plans={[wave2Plan]} />);
    expect(screen.getByLabelText(/^Saludables$/i)).toHaveValue(3);
    expect(screen.getByLabelText(/^Fallidos$/i)).toHaveValue(0);
    expect(screen.getByLabelText(/^Inalcanzables$/i)).toHaveValue(0);

    await user.click(screen.getByRole("button", { name: /Reportar Conteos Ola #2/i }));
    expect(onReportWave).toHaveBeenLastCalledWith(wave2Plan, {
      wave_number: 2,
      healthy_hosts: 3,
      failed_hosts: 0,
      unreachable_hosts: 0,
    });

    // triggerQuickWave(..., true) with max_failed_hosts: 2 and waveCount: 1 conserves sum === 1
    const highThresholdOneHost: PatchPlanItem = {
      ...SAMPLE_PLAN,
      id: "p-safe-1",
      status: "CANARY_WAVE",
      active_wave_number: 1,
      policy: {
        canary_percent: 50,
        max_wave_percent: 50,
        safe_mode_enabled: true,
        max_failed_hosts: 2,
        rollback_on_unreachable: true,
      },
      waves: [{ wave_number: 1, is_canary: true, host_ids: ["h1"] }],
    };
    rerender(<PatchPlanQueue {...baseProps} plans={[highThresholdOneHost]} />);
    await user.click(screen.getByRole("button", { name: /Activar Rollback Safe Mode/i }));
    expect(onReportWave).toHaveBeenLastCalledWith(highThresholdOneHost, {
      wave_number: 1,
      healthy_hosts: 0,
      failed_hosts: 0,
      unreachable_hosts: 1,
    });

    // And with max_failed_hosts: 2 and waveCount: 2 conserves sum === 2 (0 + 1 + 1)
    const highThresholdTwoHosts: PatchPlanItem = {
      ...highThresholdOneHost,
      id: "p-safe-2",
      waves: [{ wave_number: 1, is_canary: true, host_ids: ["h1", "h2"] }],
    };
    rerender(<PatchPlanQueue {...baseProps} plans={[highThresholdTwoHosts]} />);
    await user.click(screen.getByRole("button", { name: /Activar Rollback Safe Mode/i }));
    expect(onReportWave).toHaveBeenLastCalledWith(highThresholdTwoHosts, {
      wave_number: 1,
      healthy_hosts: 0,
      failed_hosts: 1,
      unreachable_hosts: 1,
    });
  });
});
