// SPDX-License-Identifier: GPL-3.0-only

import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { hostGridApi, setStoredToken } from "../../api/client";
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
});
