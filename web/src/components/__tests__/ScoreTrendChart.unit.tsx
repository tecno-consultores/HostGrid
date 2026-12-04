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

  it("sorts snapshots chronologically by collected_at even when input order is unsorted", () => {
    const { container } = render(
      <ScoreTrendChart
        snapshots={[
          makeSnapshot("s-mid", 60, "2026-11-22"),
          makeSnapshot("s-last", 88, "2026-11-25"),
          makeSnapshot("s-first", 45, "2026-11-20"),
        ]}
      />
    );
    expect(screen.getByText("Inicio: 2026-11-20")).toBeInTheDocument();
    expect(screen.getByText("Último: 2026-11-25")).toBeInTheDocument();
    const circles = Array.from(container.querySelectorAll("circle"));
    expect(circles).toHaveLength(3);
    const yValues = circles.map((el) => Number(el.getAttribute("cy")));
    // Higher score means smaller SVG y coordinate (45 -> 60 -> 88 => y descends strictly)
    expect(yValues[0]).toBeGreaterThan(yValues[1] ?? 0);
    expect(yValues[1]).toBeGreaterThan(yValues[2] ?? 0);
  });

  it("spaces score labels when rendering 50 snapshots so text elements do not collide", () => {
    const fifty = Array.from({ length: 50 }, (_, idx) => {
      const day = String((idx % 28) + 1).padStart(2, "0");
      const month = idx < 28 ? "10" : "11";
      return makeSnapshot(`s-${idx}`, 50 + (idx % 40), `2026-${month}-${day}`);
    });
    const { container } = render(<ScoreTrendChart snapshots={fifty} />);
    const pointLabels = container.querySelectorAll("text[data-point-label='true']");
    expect(pointLabels.length).toBeGreaterThan(0);
    expect(pointLabels.length).toBeLessThanOrEqual(10);
  });
});
