// SPDX-License-Identifier: GPL-3.0-only

import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ScoreTrendChart } from "../ScoreTrendChart";
import type { SnapshotSummary } from "../../types/api";

function makeSnapshot(id: string, score: number | null, date: string): SnapshotSummary {
  return {
    id,
    host_id: "host-1",
    previous_snapshot_id: null,
    ingestion_source: "agent_push",
    agent_version: "0.1.0",
    collected_at: `${date}T12:00:00.000Z`,
    ingested_at: `${date}T12:01:00.000Z`,
    hardening_index: score,
    lynis_version: "3.1.4",
    tests_executed: 120,
    tests_skipped: 4,
    warnings_count: 0,
    suggestions_count: 1,
    critical_cves_count: 0,
    high_cves_count: 0,
    bundle_sha256: null,
  };
}

describe("ScoreTrendChart", () => {
  it("renders empty-state message when no snapshots have a hardening index", () => {
    render(<ScoreTrendChart snapshots={[makeSnapshot("s1", null, "2026-11-20")]} />);
    expect(
      screen.getByText(/Aún no hay puntaje Lynis histórico registrado/i)
    ).toBeInTheDocument();
  });

  it("renders a single-point SVG without polyline", () => {
    const { container } = render(
      <ScoreTrendChart snapshots={[makeSnapshot("s1", 72, "2026-11-20")]} />
    );
    expect(
      screen.getByRole("img", { name: /Evolución del puntaje Lynis en 1 snapshots/i })
    ).toBeInTheDocument();
    expect(container.querySelector("polyline")).toBeNull();
    expect(screen.getByText("72")).toBeInTheDocument();
    expect(screen.getByText("Inicio: 2026-11-20")).toBeInTheDocument();
  });

  it("renders polyline and clamps out-of-range scores for multiple snapshots", () => {
    const { container } = render(
      <ScoreTrendChart
        snapshots={[
          makeSnapshot("s2", 120, "2026-11-25"),
          makeSnapshot("s1", -5, "2026-11-20"),
        ]}
      />
    );
    expect(
      screen.getByRole("img", { name: /Evolución del puntaje Lynis en 2 snapshots/i })
    ).toBeInTheDocument();
    expect(container.querySelector("polyline")).not.toBeNull();
    expect(screen.getByText("0")).toBeInTheDocument();
    expect(screen.getByText("Inicio: 2026-11-20")).toBeInTheDocument();
    expect(screen.getByText("Último: 2026-11-25")).toBeInTheDocument();
  });
});
