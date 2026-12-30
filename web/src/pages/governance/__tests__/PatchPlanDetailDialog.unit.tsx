// SPDX-License-Identifier: GPL-3.0-only

import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { PatchPlanItem } from "../../../types/api";
import { PatchPlanDetailDialog } from "../PatchPlanDetailDialog";

const FULL_PLAN: PatchPlanItem = {
  id: "p-1",
  title: "OpenSSL Security Update",
  target_host_ids: ["h-1", "h-unmapped"],
  packages: ["openssl", "libssl3"],
  canary_percent: 25,
  status: "APPROVED",
  created_by: "u-op",
  created_by_username: "op1",
  created_at: "2026-12-20T10:00:00.000Z",
  updated_at: "2026-12-20T10:05:00.000Z",
  precheck: { passed: true, eligible_host_ids: ["h-1"], blocked_host_ids: [] },
  policy: { canary_percent: 25, max_wave_percent: 50, safe_mode_enabled: true },
  waves: [{ wave_number: 1, is_canary: true, host_ids: ["h-1"] }],
  active_wave_number: 1,
  dry_run_report: null,
  wave_reports: [{ wave_number: 1, healthy_hosts: 1 }],
  approvals: [
    {
      id: "a-1",
      patch_plan_id: "p-1",
      approver_id: "u-app",
      approver_username: "checker1",
      decision: "approved",
      rationale: "Ventana validada",
      decided_at: "2026-12-20T10:04:00.000Z",
    },
  ],
};

describe("PatchPlanDetailDialog", () => {
  it("renders loading/null fallback, full plan details with host fallback, null dry_run_report, approvals, and close callback", () => {
    const onClose = vi.fn();
    const dialogRef = { current: null as HTMLDialogElement | null };

    const { rerender } = render(
      <PatchPlanDetailDialog
        dialogRef={dialogRef}
        plan={null}
        loading={true}
        hostNameById={new Map()}
        onClose={onClose}
      />
    );

    expect(screen.getByText("Detalle de Plan de Parcheo")).toBeInTheDocument();
    expect(screen.getByText("Cargando detalle del plan...")).toBeInTheDocument();

    rerender(
      <PatchPlanDetailDialog
        dialogRef={dialogRef}
        plan={FULL_PLAN}
        loading={true}
        hostNameById={new Map([["h-1", "srv-prod-01"]])}
        onClose={onClose}
      />
    );
    expect(screen.getByText("Detalle de Plan: OpenSSL Security Update")).toBeInTheDocument();
    expect(screen.getByText("Cargando detalle del plan...")).toBeInTheDocument();

    rerender(
      <PatchPlanDetailDialog
        dialogRef={dialogRef}
        plan={FULL_PLAN}
        loading={false}
        hostNameById={new Map([["h-1", "srv-prod-01"]])}
        onClose={onClose}
      />
    );

    expect(screen.getByText("Estado: APPROVED")).toBeInTheDocument();
    expect(document.querySelector("dialog h1")).toBeNull();
    expect(document.querySelector("dialog h2#plan-detail-title")).not.toBeNull();
    expect(document.querySelectorAll("dialog h3")).toHaveLength(4);
    expect(screen.getByText("Maker: op1")).toBeInTheDocument();
    expect(screen.getByText("Paquetes: openssl, libssl3")).toBeInTheDocument();
    expect(screen.getByText("Canario: 25%")).toBeInTheDocument();
    expect(screen.getByText("srv-prod-01, h-unmapped")).toBeInTheDocument();
    expect(screen.getByText("Reportes de Oleadas (1)")).toBeInTheDocument();
    expect(screen.getByText("Historial Maker-Checker")).toBeInTheDocument();
    expect(screen.getByText("checker1")).toBeInTheDocument();
    expect(screen.getByText(/Ventana validada/)).toBeInTheDocument();
    expect(screen.getByText("{}")).toBeInTheDocument();

    rerender(
      <PatchPlanDetailDialog
        dialogRef={dialogRef}
        plan={{ ...FULL_PLAN, approvals: [], dry_run_report: { ok: true } }}
        loading={false}
        hostNameById={new Map([["h-1", "srv-prod-01"]])}
        onClose={onClose}
      />
    );
    expect(screen.queryByText("Historial Maker-Checker")).not.toBeInTheDocument();
    expect(screen.getByText(/"ok": true/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Cerrar", hidden: true }));
    expect(onClose).toHaveBeenCalledTimes(1);

    fireEvent(document.querySelector("dialog")!, new Event("close"));
    expect(onClose).toHaveBeenCalledTimes(2);
  });
});
