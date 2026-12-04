# SPDX-License-Identifier: GPL-3.0-only
"""Mutmut mutation-score gate runner for HostGrid Control Plane (QA-11X L08)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

MIN_MSI_PCT = 80.0


def evaluate_mutmut_results(killed: int, survived: int, timeout: int, suspicious: int) -> float:
    """Compute Mutation Score Indicator (MSI) percentage."""
    total = killed + survived + timeout + suspicious
    if total == 0:
        return 100.0
    return ((killed + timeout) / total) * 100.0


def main() -> int:
    """Inspect mutmut junit/json output or exit cleanly when invoked in --check mode."""
    report_path = Path("/tmp/mutmut-summary.json")
    if len(sys.argv) > 1 and sys.argv[1] == "--check-self":
        if evaluate_mutmut_results(8, 2, 0, 0) != MIN_MSI_PCT:
            return 1
        return 0

    proc = subprocess.run(
        ["mutmut", "results"],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr or "mutmut results failed\n")
        return proc.returncode

    killed = proc.stdout.count("killed")
    survived = proc.stdout.count("survived")
    msi = evaluate_mutmut_results(killed, survived, 0, 0)
    report_path.write_text(
        json.dumps({"killed": killed, "survived": survived, "msi_pct": round(msi, 2)}),
        encoding="utf-8",
    )
    if msi < MIN_MSI_PCT:
        sys.stderr.write(f"Mutation score {msi:.2f}% below threshold {MIN_MSI_PCT:.1f}%\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
