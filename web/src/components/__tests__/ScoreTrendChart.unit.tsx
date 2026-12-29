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

  it("renders a centered single-point SVG without polyline and exact grid marks", () => {
    const { container } = render(
      <ScoreTrendChart snapshots={[makeSnapshot("s1", 72, "2026-11-20")]} />
    );
    const svg = screen.getByRole("img", { name: "Evolución del puntaje Lynis en 1 snapshots" });
    expect(svg).toHaveAttribute("viewBox", "0 0 560 140");
    expect(container.querySelector("polyline")).toBeNull();
    const circle = container.querySelector("circle");
    expect(circle?.getAttribute("cx")).toBe("280");
    expect(circle?.getAttribute("r")).toBe("4");
    expect(container.querySelector("title")?.textContent).toBe("2026-11-20: 72/100");
    expect(screen.getByText("72")).toBeInTheDocument();
    expect(screen.getByText("25")).toBeInTheDocument();
    expect(screen.getByText("50")).toBeInTheDocument();
    expect(screen.getByText("75")).toBeInTheDocument();
    expect(screen.getByText("100")).toBeInTheDocument();
    expect(screen.getByText("Inicio: 2026-11-20")).toBeInTheDocument();
    expect(screen.getByText("Último: 2026-11-20")).toBeInTheDocument();
  });

  it("renders exact polyline coordinates and clamps out-of-range scores [0..100] and label top y>=12", () => {
    const { container } = render(
      <ScoreTrendChart
        snapshots={[
          makeSnapshot("s2", 120, "2026-11-25"),
          makeSnapshot("s1", -5, "2026-11-20"),
        ]}
      />
    );
    expect(
      screen.getByRole("img", { name: "Evolución del puntaje Lynis en 2 snapshots" })
    ).toBeInTheDocument();
    // width=560, height=140, padX=28, padY=18 -> innerW=504, innerH=104
    // score=0 -> (28.0, 122.0); score=100 -> (532.0, 18.0)
    const polyline = container.querySelector("polyline");
    expect(polyline?.getAttribute("points")).toBe("28.0,122.0 532.0,18.0");
    const labels = Array.from(container.querySelectorAll("text[data-point-label='true']"));
    expect(labels.map((el) => el.textContent)).toEqual(["0", "100"]);
    expect(Number(labels[0]?.getAttribute("y"))).toBe(114);
    expect(Number(labels[1]?.getAttribute("y"))).toBe(12);
    expect(screen.getByText("Inicio: 2026-11-20")).toBeInTheDocument();
    expect(screen.getByText("Último: 2026-11-25")).toBeInTheDocument();
  });

  it("sorts snapshots chronologically and renders all 8 point labels when total <= 8", () => {
    const eight = [8, 3, 1, 7, 2, 6, 4, 5].map((day) =>
      makeSnapshot(`s-${day}`, 40 + day * 5, `2026-11-0${day}`)
    );
    const { container } = render(<ScoreTrendChart snapshots={eight} />);
    expect(screen.getByText("Inicio: 2026-11-01")).toBeInTheDocument();
    expect(screen.getByText("Último: 2026-11-08")).toBeInTheDocument();
    const circles = Array.from(container.querySelectorAll("circle"));
    expect(circles).toHaveLength(8);
    expect(circles[0]?.getAttribute("r")).toBe("4");
    const yValues = circles.map((el) => Number(el.getAttribute("cy")));
    expect(yValues[0]).toBeGreaterThan(yValues[7] ?? 0);
    expect(container.querySelectorAll("text[data-point-label='true']")).toHaveLength(8);
  });

  it("thins labels for >8 points and shrinks circle radius r=3 only when >25 snapshots", () => {
    const makeSeries = (count: number) =>
      Array.from({ length: count }, (_, idx) => {
        const day = String((idx % 28) + 1).padStart(2, "0");
        const month = idx < 28 ? "10" : "11";
        return makeSnapshot(`s-${idx}`, 50 + (idx % 40), `2026-${month}-${day}`);
      });

    // Exactly 25 snapshots -> r="4"
    const r25 = render(<ScoreTrendChart snapshots={makeSeries(25)} />);
    const c25 = r25.container.querySelectorAll("circle");
    expect(c25).toHaveLength(25);
    expect(c25[0]?.getAttribute("r")).toBe("4");
    const labels25 = Array.from(r25.container.querySelectorAll("text[data-point-label='true']"));
    // First and last points are always labeled; intermediate points spaced by step=4
    expect(labels25.length).toBeGreaterThanOrEqual(6);
    expect(labels25.length).toBeLessThanOrEqual(8);
    r25.unmount();

    // 26 snapshots -> r="3"
    const r26 = render(<ScoreTrendChart snapshots={makeSeries(26)} />);
    expect(r26.container.querySelector("circle")?.getAttribute("r")).toBe("3");
    r26.unmount();

    // 9 snapshots -> labelStep = ceil(9/8) = 2 -> indices 0, 2, 4, 6, 8 labeled (5 labels, not 9)
    const r9 = render(<ScoreTrendChart snapshots={makeSeries(9)} />);
    const labels9 = r9.container.querySelectorAll("text[data-point-label='true']");
    expect(labels9).toHaveLength(5);
    r9.unmount();
  });
});
