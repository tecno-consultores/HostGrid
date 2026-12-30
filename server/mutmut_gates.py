# SPDX-License-Identifier: GPL-3.0-only
"""Mutmut mutation-score gate runner for HostGrid Control Plane (QA-11X L08)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

MIN_MSI_PCT = 80.0


def evaluate_mutmut_results(
    killed: int,
    survived: int,
    timeout: int,
    suspicious: int,
    no_tests: int = 0,
    not_checked: int = 0,
) -> float:
    """Compute Mutation Score Indicator (MSI) percentage; fail closed on zero/untested mutants."""
    total = killed + survived + timeout + suspicious + no_tests + not_checked
    if total == 0 or no_tests > 0 or not_checked > 0:
        return 0.0
    return ((killed + timeout) / total) * 100.0


def _resolve_mutmut_bin() -> str:
    env_bin = os.environ.get("MUTMUT_BIN", "").strip()
    if env_bin:
        return env_bin
    sibling = Path(sys.executable).resolve().parent / "mutmut"
    return str(sibling) if sibling.exists() else "mutmut"


def _load_cicd_stats(stats_path: Path) -> dict[str, int]:
    if not stats_path.exists():
        raise FileNotFoundError(f"Missing mutmut stats file: {stats_path}")
    raw = json.loads(stats_path.read_text(encoding="utf-8"))
    return {
        "killed": int(raw.get("killed", 0)),
        "survived": int(raw.get("survived", 0)),
        "timeout": int(raw.get("timeout", 0)),
        "suspicious": int(raw.get("suspicious", 0)),
        "no_tests": int(raw.get("no_tests", 0)),
        "not_checked": int(raw.get("not_checked", 0)),
    }


def _run_mutmut_suite(mutmut_bin: str) -> Path:
    stats_path = Path("mutants/mutmut-cicd-stats.json")
    stats_path.unlink(missing_ok=True)
    subprocess.run([mutmut_bin, "run", "--max-children", "2"], check=False)  # noqa: S603
    export_proc = subprocess.run(  # noqa: S603
        [mutmut_bin, "export-cicd-stats"],
        check=False,
        capture_output=True,
        text=True,
    )
    if export_proc.returncode != 0:
        raise RuntimeError(export_proc.stderr or "mutmut export-cicd-stats failed")
    return stats_path


def _write_summary(report_path: Path, counts: dict[str, int], msi: float) -> None:
    total = sum(counts.values())
    payload = {**counts, "total": total, "msi_pct": round(msi, 2), "min_msi_pct": MIN_MSI_PCT}
    report_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    sys.stdout.write(
        f"Mutmut MSI: {msi:.2f}% (killed={counts['killed']}, survived={counts['survived']}, "
        f"timeout={counts['timeout']}, suspicious={counts['suspicious']}, "
        f"no_tests={counts['no_tests']}, not_checked={counts['not_checked']}, total={total})\n"
    )


def _run_self_check() -> int:
    ok = (
        evaluate_mutmut_results(0, 0, 0, 0) == 0.0
        and evaluate_mutmut_results(8, 2, 0, 0) == MIN_MSI_PCT
        and evaluate_mutmut_results(10, 0, 0, 0, no_tests=1) == 0.0
        and evaluate_mutmut_results(10, 0, 0, 0, not_checked=1) == 0.0
    )
    return 0 if ok else 1


def main() -> int:
    """Execute real mutmut suite and enforce MSI >= 80.0% (fail-closed on 0/untested mutants)."""
    if len(sys.argv) > 1 and sys.argv[1] == "--check-self":
        return _run_self_check()

    default_report = str(Path(tempfile.gettempdir()) / "mutmut-summary.json")
    report_path = Path(os.environ.get("MUTMUT_REPORT_PATH", default_report))
    try:
        stats_path = _run_mutmut_suite(_resolve_mutmut_bin())
        counts = _load_cicd_stats(stats_path)
    except (OSError, RuntimeError, ValueError) as exc:
        sys.stderr.write(f"mutmut execution failed: {exc}\n")
        return 1

    msi = evaluate_mutmut_results(
        counts["killed"],
        counts["survived"],
        counts["timeout"],
        counts["suspicious"],
        no_tests=counts["no_tests"],
        not_checked=counts["not_checked"],
    )
    _write_summary(report_path, counts, msi)
    if counts["no_tests"] > 0 or counts["not_checked"] > 0:
        sys.stderr.write(
            f"Fail-closed: untested mutants detected "
            f"(no_tests={counts['no_tests']}, not_checked={counts['not_checked']})\n"
        )
        return 1
    if msi < MIN_MSI_PCT:
        sys.stderr.write(f"Mutation score {msi:.2f}% below threshold {MIN_MSI_PCT:.1f}%\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
