#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Motor determinista de estado y ledger para qa-11x-convergence-loop."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from _common import (  # noqa: E402
    atomic_write_json,
    atomic_write_text,
    build_git_command,
    load_json_no_duplicate_keys,
    parse_json_no_duplicate_keys,
    redact_secrets,
)

EXIT_OK = 0
EXIT_STOP_FAILED = 1
EXIT_CLI_ERROR = 2
EXIT_BREAKER_42 = 42

STATE_SCHEMA_VERSION = "1.0"
DEFAULT_MAX_ROUNDS = 5
MIN_MAX_ROUNDS = 1
MAX_MAX_ROUNDS = 20

STATE_REL_PATH = Path(".agents/.cache/convergence_state.json")
REPORTS_REL_DIR = Path(".agents/artifacts/convergence")

RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
TOPIC_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._:/-]{1,127}$")
SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/~^-]{1,128}$")
WHITESPACE_RE = re.compile(r"\s+")

VALID_AXES: frozenset[str] = frozenset(
    {
        "inconsistency",
        "abnormality",
        "error",
        "contradiction",
        "orphan",
        "improvement",
        "omission",
        "real_behavior_gap",
    }
)
VALID_SEVERITIES: frozenset[str] = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})
VALID_FINDING_STATUSES: frozenset[str] = frozenset(
    {"OPEN", "FIXED", "UNFIXABLE_ACCEPTED", "DEFERRED_HUMAN"}
)
VALID_WAVES: frozenset[str] = frozenset(
    {"CRITICAL_HIGH", "MEDIUM", "LOW", "AUDIT_ONLY", "NONE"}
)
VALID_ROADMAP_STATUSES: frozenset[str] = frozenset(
    {"ALIGNED", "EMPTY_LIVING", "SKIPPED_STARTER", "GAPS_FOUND"}
)
VALID_DECISION_CATEGORIES: frozenset[str] = frozenset(
    {
        "DESIGN_TRADEOFF",
        "DELTA_SPEC",
        "PHASE0_RATIFICATION",
        "UNFIXABLE_WAIVER",
        "SECURITY_CRITICAL_WAIVER",
        "DESTRUCTIVE_BREAKING_CHANGE",
        "AMBIGUITY",
    }
)
HUMAN_ONLY_CATEGORIES: frozenset[str] = frozenset(
    {"SECURITY_CRITICAL_WAIVER", "DESTRUCTIVE_BREAKING_CHANGE"}
)
VALID_RESOLVERS: frozenset[str] = frozenset({"curia", "human", "deferred_human"})
TERMINAL_STATUSES: frozenset[str] = frozenset(
    {"CONVERGED", "STABLE_RESIDUAL", "MAX_ROUNDS", "STOP_FAILED", "CYCLE_DETECTED"}
)

CHURN_EXCLUDED_EXACT: frozenset[str] = frozenset(
    {
        "CHANGELOG.md",
        "CHANGELOG.es.md",
        "TESTING.md",
        "TESTING.es.md",
        "ROADMAP.md",
        "ROADMAP.es.md",
        "README.md",
        "README.es.md",
        "RESOURCES.md",
        "RESOURCES.es.md",
        "FAQ.md",
        "FAQ.es.md",
        "AGENTS.md",
        "manifest.json",
        "llms.txt",
        "llms-full.txt",
    }
)
CHURN_EXCLUDED_PREFIXES: tuple[str, ...] = (
    "docs/",
    ".agents/artifacts/",
    ".agents/.cache/",
)
COMMENT_PREFIXES: tuple[str, ...] = ("#", "//", "/*", "*", "<!--")


class ConvergenceInputError(ValueError):
    """Error de validación de CLI, esquema o seguridad de ruta (exit 2)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ConvergenceBreakerError(RuntimeError):
    """Cortacircuitos determinista de ciclo o conflicto LOCKED (exit 42)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_text(value: str, *, max_len: int = 1000) -> str:
    return redact_secrets(value).replace("\r", " ").strip()[:max_len]


def _normalize_rel_path(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _is_churn_excluded(rel_path: str) -> bool:
    norm = _normalize_rel_path(rel_path)
    if norm in CHURN_EXCLUDED_EXACT or norm.startswith(CHURN_EXCLUDED_PREFIXES):
        return True
    return norm.endswith(".md") and "/" not in norm


def _assert_no_symlink_under(base: Path, target: Path) -> None:
    base_abs = Path(os.path.abspath(base))
    target_abs = Path(os.path.abspath(target))
    if not target_abs.is_relative_to(base_abs):
        raise ConvergenceInputError(
            "PATH_ESCAPE", f"Ruta fuera del workspace: {target}"
        )
    cursor = base_abs
    for part in target_abs.relative_to(base_abs).parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ConvergenceInputError(
                "SYMLINK_REJECTED", f"Symlink rechazado: {cursor}"
            )


def _resolve_workspace(raw_ws: str) -> Path:
    ws = Path(raw_ws)
    if ws.is_symlink():
        raise ConvergenceInputError(
            "SYMLINK_REJECTED", f"Workspace symlink rechazado: {raw_ws}"
        )
    resolved = ws.resolve()
    if not resolved.is_dir():
        raise ConvergenceInputError(
            "INVALID_WORKSPACE", f"Workspace inexistente: {raw_ws}"
        )
    return resolved


def _resolve_workspace_child(
    workspace: Path, raw_path: str | None, default_rel: Path
) -> Path:
    target = workspace / default_rel if raw_path is None else Path(raw_path)
    resolved = target if target.is_absolute() else workspace / target
    _assert_no_symlink_under(workspace, resolved)
    return resolved


def _run_git(workspace: Path, *args: str) -> str | None:
    proc = subprocess.run(
        build_git_command(workspace, *args),
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    out = proc.stdout.strip()
    return out if proc.returncode == 0 and out else None


def _is_git_repo(workspace: Path) -> bool:
    return _run_git(workspace, "rev-parse", "--is-inside-work-tree") == "true"


def _is_working_tree_dirty(workspace: Path) -> bool:
    return _run_git(workspace, "status", "--porcelain") is not None


def _load_state(workspace: Path, raw_state: str | None) -> tuple[Path, dict[str, Any]]:
    state_path = _resolve_workspace_child(workspace, raw_state, STATE_REL_PATH)
    if not state_path.is_file():
        raise ConvergenceInputError(
            "STATE_NOT_FOUND", f"Estado no inicializado: {state_path}"
        )
    try:
        data = load_json_no_duplicate_keys(state_path)
    except (OSError, ValueError) as exc:
        raise ConvergenceInputError("INVALID_STATE_JSON", str(exc)) from exc
    if not isinstance(data, dict) or data.get("schema_version") != STATE_SCHEMA_VERSION:
        raise ConvergenceInputError(
            "INVALID_STATE_SCHEMA", "Esquema de estado inválido."
        )
    return state_path, data


def _save_state(state_path: Path, state: dict[str, Any]) -> None:
    state["updated_at"] = _utc_now()
    atomic_write_json(state_path, state, mode=0o600, fsync=True)


def _load_json_input(workspace: Path, raw_path: str) -> Any:
    if raw_path == "-":
        try:
            return parse_json_no_duplicate_keys(sys.stdin.read(), context="stdin")
        except ValueError as exc:
            raise ConvergenceInputError("INVALID_JSON", str(exc)) from exc
    src = _resolve_workspace_child(workspace, raw_path, Path(raw_path))
    try:
        return load_json_no_duplicate_keys(src)
    except (OSError, ValueError) as exc:
        raise ConvergenceInputError("INVALID_JSON", str(exc)) from exc


def compute_finding_fingerprint(axis: str, rel_file: str, summary: str) -> str:
    """Calcula huella SHA-256 determinista (16 hex) para un hallazgo de auditoría."""
    norm_file = _normalize_rel_path(rel_file).lower()
    norm_summary = WHITESPACE_RE.sub(" ", _clean_text(summary)).lower()
    canonical = f"{axis.lower()}\x1f{norm_file}\x1f{norm_summary}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _validate_run_id(raw_run_id: str | None) -> str:
    run_id = raw_run_id or datetime.now(UTC).strftime("conv-%Y%m%d-%H%M%S")
    if not RUN_ID_RE.match(run_id):
        raise ConvergenceInputError("INVALID_RUN_ID", f"run_id inválido: {run_id!r}")
    return run_id


def _validate_max_rounds(max_rounds: int) -> int:
    if not (MIN_MAX_ROUNDS <= max_rounds <= MAX_MAX_ROUNDS):
        raise ConvergenceInputError(
            "INVALID_MAX_ROUNDS",
            f"max_rounds debe estar entre {MIN_MAX_ROUNDS} y {MAX_MAX_ROUNDS}.",
        )
    return max_rounds


def _capture_git_init_context(
    workspace: Path, audit_only: bool
) -> tuple[str, str | None]:
    if not _is_git_repo(workspace):
        return "nogit", None
    if not audit_only and _is_working_tree_dirty(workspace):
        raise ConvergenceInputError(
            "DIRTY_WORKING_TREE",
            "El árbol Git debe estar limpio antes de iniciar el loop "
            "(o use --audit-only).",
        )
    branch = _run_git(workspace, "rev-parse", "--abbrev-ref", "HEAD") or "nogit"
    initial_tree = _run_git(workspace, "rev-parse", "HEAD^{tree}")
    return branch, initial_tree


def cmd_init(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Inicializa el estado 0600 exigiendo árbol limpio salvo --audit-only."""
    workspace = _resolve_workspace(args.workspace)
    run_id = _validate_run_id(args.run_id)
    max_rounds = _validate_max_rounds(args.max_rounds)
    state_path = _resolve_workspace_child(workspace, args.state_path, STATE_REL_PATH)
    branch_name, initial_tree = _capture_git_init_context(
        workspace, bool(args.audit_only)
    )
    work_branch = branch_name if args.audit_only else f"qa-11x/converge-{run_id}"
    now = _utc_now()
    state: dict[str, Any] = {
        "schema_version": STATE_SCHEMA_VERSION,
        "run_id": run_id,
        "created_at": now,
        "updated_at": now,
        "base_branch": branch_name,
        "work_branch": work_branch,
        "audit_only": bool(args.audit_only),
        "max_rounds": max_rounds,
        "low_pass_done": False,
        "on_missing_curia": args.on_missing_curia,
        "include_pending_roadmap": bool(args.include_pending_roadmap),
        "status": "INITIALIZED",
        "initial_tree_sha": initial_tree,
        "baseline_file_blobs": {},
        "baseline_intent": None,
        "decisions": [],
        "rounds": [],
        "failed_rounds_count": 0,
        "consecutive_failed_rounds": 0,
        "breaker_reason": None,
    }
    _save_state(state_path, state)
    return EXIT_OK, {"ok": True, "state_path": str(state_path), "state": state}


def _build_baseline_payload(
    args: argparse.Namespace, workspace: Path
) -> dict[str, Any]:
    if args.input:
        raw = _load_json_input(workspace, args.input)
        if not isinstance(raw, dict):
            raise ConvergenceInputError(
                "INVALID_BASELINE", "El baseline debe ser objeto JSON."
            )
        return raw
    return {
        "changelog_scope": args.changelog_scope or "Unreleased + last 3 releases",
        "active_specs": list(args.active_spec),
        "draft_pending_specs": list(args.draft_pending_spec),
        "out_of_scope_guards": list(args.out_of_scope_guard),
        "roadmap_status": args.roadmap_status or "ALIGNED",
    }


def _clean_list_paths(raw_items: Any) -> list[str]:
    return [_normalize_rel_path(str(item)) for item in raw_items]


def _clean_list_texts(raw_items: Any) -> list[str]:
    return [_clean_text(str(item), max_len=512) for item in raw_items]


def cmd_record_baseline(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Persiste snapshot compacto de la tríada Fase 0 (CHANGELOG + Specs + ROADMAP)."""
    workspace = _resolve_workspace(args.workspace)
    state_path, state = _load_state(workspace, args.state_path)
    raw = _build_baseline_payload(args, workspace)
    roadmap_status = str(raw.get("roadmap_status", "")).strip()
    if roadmap_status not in VALID_ROADMAP_STATUSES:
        raise ConvergenceInputError(
            "INVALID_ROADMAP_STATUS", f"roadmap_status inválido: {roadmap_status}"
        )
    baseline = {
        "changelog_scope": _clean_text(
            str(raw.get("changelog_scope", "")), max_len=512
        ),
        "active_specs": _clean_list_paths(raw.get("active_specs", [])),
        "draft_pending_specs": _clean_list_paths(raw.get("draft_pending_specs", [])),
        "out_of_scope_guards": _clean_list_texts(raw.get("out_of_scope_guards", [])),
        "roadmap_status": roadmap_status,
        "recorded_at": _utc_now(),
    }
    state["baseline_intent"] = baseline
    _save_state(state_path, state)
    return EXIT_OK, {"ok": True, "baseline_intent": baseline}


def _extract_decision_payload(
    args: argparse.Namespace, workspace: Path
) -> dict[str, Any]:
    if not args.input:
        return {
            "topic_key": args.topic_key,
            "category": args.category,
            "decision": args.decision,
            "rationale": args.rationale,
            "resolver": args.resolver,
            "affected_files": list(args.affected_file),
            "override_poc": args.override_poc,
        }
    raw = _load_json_input(workspace, args.input)
    if not isinstance(raw, dict):
        raise ConvergenceInputError("INVALID_DECISION", "Decisión JSON inválida.")
    payload = raw.get("payload")
    return (
        dict(payload)
        if raw.get("kind") == "verdict" and isinstance(payload, dict)
        else dict(raw)
    )


def _require_non_empty_text(raw: Any, label: str, max_len: int) -> str:
    cleaned = _clean_text(str(raw or ""), max_len=max_len)
    if not cleaned:
        raise ConvergenceInputError(
            "INVALID_DECISION", f"Campo requerido vacío: {label}"
        )
    return cleaned


MIN_OVERRIDE_POC_LENGTH = 12
MIN_HUMAN_ATTESTATION_LENGTH = 8
_TRIVIAL_OVERRIDE_POCS: frozenset[str] = frozenset(
    {"ok", "yes", "true", "test", "override", "bypass", "none", "n/a", "todo", "fix"}
)


def _require_opt_str(raw: Any, max_len: int) -> str | None:
    return _clean_text(str(raw), max_len=max_len) if raw else None


def _validate_override_poc(override_poc: str | None) -> str | None:
    if override_poc is None:
        return None
    stripped = override_poc.strip()
    if (
        len(stripped) < MIN_OVERRIDE_POC_LENGTH
        or stripped.lower() in _TRIVIAL_OVERRIDE_POCS
    ):
        raise ConvergenceInputError(
            "TRIVIAL_OVERRIDE_POC",
            "override_poc debe aportar evidencia verificable "
            "(>= 12 caracteres no triviales).",
        )
    return stripped


def _validate_decision_enums(topic_key: str, category: str, resolver: str) -> None:
    if not TOPIC_KEY_RE.match(topic_key) or category not in VALID_DECISION_CATEGORIES:
        raise ConvergenceInputError(
            "INVALID_DECISION", "topic_key o category inválido."
        )
    if resolver not in VALID_RESOLVERS:
        raise ConvergenceInputError(
            "INVALID_DECISION", f"resolver inválido: {resolver}"
        )


def _validate_decision_fields(raw: dict[str, Any]) -> dict[str, Any]:
    topic_key = str(raw.get("topic_key") or "").strip()
    category = str(raw.get("category") or "").strip()
    resolver = str(raw.get("resolver") or "").strip()
    _validate_decision_enums(topic_key, category, resolver)
    raw_poc = _require_opt_str(raw.get("override_poc"), 2000)
    override_poc = _validate_override_poc(raw_poc)
    attestation = _require_opt_str(raw.get("human_attestation"), 512)
    return {
        "topic_key": topic_key,
        "category": category,
        "decision": _require_non_empty_text(raw.get("decision"), "decision", 1000),
        "rationale": _require_non_empty_text(raw.get("rationale"), "rationale", 2000),
        "resolver": resolver,
        "affected_files": _clean_list_paths(raw.get("affected_files", [])),
        "override_poc": override_poc,
        "human_attestation": attestation,
    }


def _apply_curia_authority_guard(
    category: str, resolver: str, human_attestation: str | None = None
) -> tuple[str, str]:
    if resolver == "deferred_human":
        return "deferred_human", "DEFERRED_HUMAN"
    if category in HUMAN_ONLY_CATEGORIES and resolver == "curia":
        return "deferred_human", "DEFERRED_HUMAN"
    if category in HUMAN_ONLY_CATEGORIES and resolver == "human":
        att = (human_attestation or "").strip()
        if (
            len(att) < MIN_HUMAN_ATTESTATION_LENGTH
            or att.lower() in _TRIVIAL_OVERRIDE_POCS
        ):
            raise ConvergenceInputError(
                "UNVERIFIED_HUMAN_OVERRIDE",
                f"category '{category}' con resolver=human exige "
                "--human-attestation verificable (>= 8 chars).",
            )
    return resolver, "LOCKED"


def _find_latest_locked(
    decisions: list[dict[str, Any]], topic_key: str
) -> dict[str, Any] | None:
    for entry in reversed(decisions):
        if entry["topic_key"] == topic_key and entry["status"] == "LOCKED":
            return cast(dict[str, Any], entry)
    return None


def _check_locked_decision_conflict(
    decisions: list[dict[str, Any]],
    topic_key: str,
    new_decision: str,
    override_poc: str | None,
) -> None:
    latest = _find_latest_locked(decisions, topic_key)
    if latest is None or latest["decision"] == new_decision:
        return
    if not override_poc:
        raise ConvergenceBreakerError(
            "LOCKED_DECISION_CONFLICT",
            f"Intento de revertir decisión LOCKED '{topic_key}' sin override_poc.",
        )
    latest["status"] = "OVERRIDDEN_WITH_POC"


def cmd_record_decision(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Registra una decisión en el Decision Ledger con límites de autoridad curia."""
    workspace = _resolve_workspace(args.workspace)
    state_path, state = _load_state(workspace, args.state_path)
    raw_payload = _extract_decision_payload(args, workspace)
    cli_attestation = getattr(args, "human_attestation", None)
    if cli_attestation and not raw_payload.get("human_attestation"):
        raw_payload = {**raw_payload, "human_attestation": cli_attestation}
    fields = _validate_decision_fields(raw_payload)
    resolver, status = _apply_curia_authority_guard(
        fields["category"], fields["resolver"], fields["human_attestation"]
    )
    _check_locked_decision_conflict(
        state["decisions"],
        fields["topic_key"],
        fields["decision"],
        fields["override_poc"],
    )
    entry = {
        "topic_key": fields["topic_key"],
        "category": fields["category"],
        "decision": fields["decision"],
        "rationale": fields["rationale"],
        "resolver": resolver,
        "status": status,
        "affected_files": fields["affected_files"],
        "recorded_round": len(state["rounds"]),
        "override_poc": fields["override_poc"],
        "recorded_at": _utc_now(),
    }
    state["decisions"].append(entry)
    _save_state(state_path, state)
    return EXIT_OK, {"ok": True, "decision": entry}


def _locked_topic_keys(state: dict[str, Any]) -> set[str]:
    return {
        str(d["topic_key"]) for d in state["decisions"] if d.get("status") == "LOCKED"
    }


def _validate_finding_enums(axis: str, severity: str, status: str) -> None:
    if axis not in VALID_AXES or severity not in VALID_SEVERITIES:
        raise ConvergenceInputError(
            "INVALID_FINDING", f"axis/severity inválidos: {axis}/{severity}"
        )
    if status not in VALID_FINDING_STATUSES:
        raise ConvergenceInputError("INVALID_FINDING", f"status inválido: {status}")


def _validate_finding_core(raw: Any) -> tuple[str, str, str, str, str]:
    if not isinstance(raw, dict):
        raise ConvergenceInputError(
            "INVALID_FINDING", "Cada hallazgo debe ser objeto JSON."
        )
    axis = str(raw.get("axis", "")).strip().lower()
    severity = str(raw.get("severity", "")).strip().upper()
    status = str(raw.get("status", "OPEN")).strip().upper()
    _validate_finding_enums(axis, severity, status)
    rel_file = _normalize_rel_path(str(raw.get("file", "")))
    summary = _clean_text(str(raw.get("summary", "")), max_len=1000)
    if not rel_file or not summary:
        raise ConvergenceInputError("INVALID_FINDING", "file o summary inválido.")
    return axis, severity, status, rel_file, summary


def _assert_unfixable_authorized(
    status: str, decision_ref: str | None, locked_topics: set[str]
) -> None:
    if status == "UNFIXABLE_ACCEPTED" and (decision_ref or "") not in locked_topics:
        raise ConvergenceInputError(
            "UNVERIFIED_UNFIXABLE_WAIVER",
            "UNFIXABLE_ACCEPTED exige decision_ref LOCKED en Decision Ledger.",
        )


def _normalize_single_finding(raw: Any, locked_topics: set[str]) -> dict[str, Any]:
    axis, severity, status, rel_file, summary = _validate_finding_core(raw)
    topic_key = str(raw["topic_key"]) if raw.get("topic_key") else None
    decision_ref = str(raw["decision_ref"]) if raw.get("decision_ref") else topic_key
    _assert_unfixable_authorized(status, decision_ref, locked_topics)
    return {
        "fingerprint": compute_finding_fingerprint(axis, rel_file, summary),
        "axis": axis,
        "severity": severity,
        "status": status,
        "file": rel_file,
        "summary": summary,
        "evidence": _clean_text(str(raw.get("evidence", "")), max_len=2000),
        "topic_key": topic_key,
        "decision_ref": decision_ref,
    }


def _extract_code_diff_line(line: str, prefix: str) -> str | None:
    if not line.startswith(prefix) or line.startswith(("+++", "---", "@@")):
        return None
    body = _clean_text(line[1:], max_len=400)
    if not body or body.startswith(COMMENT_PREFIXES):
        return None
    return body


def _parse_diff_lines(diff_text: str) -> dict[str, list[str]]:
    added: list[str] = []
    removed: list[str] = []
    for line in diff_text.splitlines():
        add_body = _extract_code_diff_line(line, "+")
        if add_body is not None:
            added.append(add_body)
            continue
        rem_body = _extract_code_diff_line(line, "-")
        if rem_body is not None:
            removed.append(rem_body)
    return {"added": added, "removed": removed}


def _validate_git_ref(raw_ref: str | None) -> str:
    ref = raw_ref or "HEAD"
    if not SAFE_GIT_REF_RE.match(ref) or ref.startswith("-"):
        raise ConvergenceInputError(
            "INVALID_GIT_REF", f"Referencia Git insegura: {ref!r}"
        )
    return ref


def _resolve_commit_and_tree(workspace: Path, raw_ref: str | None) -> tuple[str, str]:
    ref = _validate_git_ref(raw_ref)
    commit_sha = _run_git(workspace, "rev-parse", "--verify", f"{ref}^{{commit}}")
    tree_sha = _run_git(workspace, "rev-parse", "--verify", f"{ref}^{{tree}}")
    if not commit_sha or not tree_sha:
        raise ConvergenceInputError("INVALID_GIT_REF", f"Commit no encontrado: {ref!r}")
    return commit_sha, tree_sha


def _ensure_baseline_blob(
    workspace: Path, commit_sha: str, rel: str, baseline_blobs: dict[str, str]
) -> None:
    if rel in baseline_blobs:
        return
    parent_blob = _run_git(workspace, "rev-parse", "--verify", f"{commit_sha}~1:{rel}")
    if parent_blob:
        baseline_blobs[rel] = parent_blob


def _capture_single_file_git_meta(
    workspace: Path,
    commit_sha: str,
    rel: str,
    baseline_blobs: dict[str, str],
) -> tuple[str | None, dict[str, list[str]] | None]:
    _ensure_baseline_blob(workspace, commit_sha, rel, baseline_blobs)
    cur_blob = _run_git(workspace, "rev-parse", "--verify", f"{commit_sha}:{rel}")
    diff_txt = (
        _run_git(workspace, "show", "--format=", "--unified=0", commit_sha, "--", rel)
        or ""
    )
    hunks = _parse_diff_lines(diff_txt)
    return cur_blob, (hunks if hunks["added"] or hunks["removed"] else None)


def _list_tracked_code_changes(workspace: Path, commit_sha: str) -> list[str]:
    changed_raw = _run_git(
        workspace, "diff-tree", "--no-commit-id", "--name-only", "-r", commit_sha
    )
    if not changed_raw:
        return []
    return [
        _normalize_rel_path(f)
        for f in changed_raw.splitlines()
        if not _is_churn_excluded(f)
    ]


def _append_file_git_meta(
    workspace: Path,
    commit_sha: str,
    rel: str,
    state: dict[str, Any],
    file_blobs: dict[str, str],
    file_hunks: dict[str, dict[str, list[str]]],
) -> None:
    blob, hunks = _capture_single_file_git_meta(
        workspace, commit_sha, rel, state["baseline_file_blobs"]
    )
    if blob:
        file_blobs[rel] = blob
    if hunks:
        file_hunks[rel] = hunks


def _collect_git_round_snapshot(
    workspace: Path, state: dict[str, Any], raw_ref: str | None
) -> tuple[str | None, str | None, dict[str, str], dict[str, dict[str, list[str]]]]:
    if state["audit_only"] or not _is_git_repo(workspace):
        return None, None, {}, {}
    commit_sha, tree_sha = _resolve_commit_and_tree(workspace, raw_ref)
    file_blobs: dict[str, str] = {}
    file_hunks: dict[str, dict[str, list[str]]] = {}
    for rel in _list_tracked_code_changes(workspace, commit_sha):
        _append_file_git_meta(workspace, commit_sha, rel, state, file_blobs, file_hunks)
    return commit_sha, tree_sha, file_blobs, file_hunks


def _committed_rounds(state: dict[str, Any]) -> list[dict[str, Any]]:
    rounds: list[dict[str, Any]] = state["rounds"]
    return [r for r in rounds if r["status"] == "COMMITTED"]


def _prior_tree_shas(
    state: dict[str, Any], committed: list[dict[str, Any]]
) -> set[str]:
    trees: set[str] = set()
    initial = state.get("initial_tree_sha")
    if initial:
        trees.add(str(initial))
    for rnd in committed:
        tsha = rnd.get("tree_sha")
        if tsha:
            trees.add(str(tsha))
    return trees


def _blob_history_for_file(
    state: dict[str, Any], committed: list[dict[str, Any]], rel: str
) -> list[str]:
    history: list[str] = []
    base_blob = state["baseline_file_blobs"].get(rel)
    if base_blob:
        history.append(base_blob)
    for prior in committed:
        prev_blob = prior.get("file_blobs", {}).get(rel)
        if prev_blob:
            history.append(prev_blob)
    return history


def _detect_blob_cycle(
    state: dict[str, Any], committed: list[dict[str, Any]], file_blobs: dict[str, str]
) -> str | None:
    for rel, new_blob in file_blobs.items():
        history = _blob_history_for_file(state, committed, rel)
        if history and new_blob in history and new_blob != history[-1]:
            return f"BLOB_SHA_CYCLE:{rel}:{new_blob[:12]}"
    return None


def _is_same_commit_as_last(committed: list[dict[str, Any]], commit_sha: str) -> bool:
    return bool(committed) and committed[-1].get("commit_sha") == commit_sha


def _detect_tree_or_blob_cycle(
    state: dict[str, Any],
    commit_sha: str | None,
    tree_sha: str | None,
    file_blobs: dict[str, str],
) -> str | None:
    if not commit_sha or not tree_sha:
        return None
    committed = _committed_rounds(state)
    if _is_same_commit_as_last(committed, commit_sha):
        return None
    if tree_sha in _prior_tree_shas(state, committed):
        return f"TREE_SHA_CYCLE:{tree_sha[:12]}"
    return _detect_blob_cycle(state, committed, file_blobs)


def _has_reversed_hunks(
    current: dict[str, list[str]], prior: dict[str, list[str]]
) -> bool:
    if set(current["added"]).intersection(prior.get("removed", [])):
        return True
    removed = set(current["removed"])
    return (
        bool(removed)
        and not current["added"]
        and removed.issubset(set(prior.get("added", [])))
    )


def _find_hunk_reversal_for_file(
    committed: list[dict[str, Any]], rel: str, hunks: dict[str, list[str]]
) -> str | None:
    for prior in committed:
        prior_h = prior.get("file_hunks", {}).get(rel)
        if prior_h and _has_reversed_hunks(hunks, prior_h):
            return f"HUNK_REVERSAL:{rel}:round_{prior['round_number']}"
    return None


def _detect_hunk_reversal(
    state: dict[str, Any], file_hunks: dict[str, dict[str, list[str]]]
) -> str | None:
    committed = _committed_rounds(state)
    for rel, hunks in file_hunks.items():
        hit = _find_hunk_reversal_for_file(committed, rel, hunks)
        if hit:
            return hit
    return None


def _collect_prior_finding_statuses(state: dict[str, Any]) -> dict[str, list[str]]:
    prior_states: dict[str, list[str]] = {}
    for rnd in state["rounds"]:
        if rnd["status"] == "FAILED_ROUND":
            continue
        for item in rnd["findings"]:
            prior_states.setdefault(item["fingerprint"], []).append(item["status"])
    return prior_states


def _is_oscillating_history(hist: list[str]) -> bool:
    return (
        "OPEN" in hist and "FIXED" in hist and hist.index("OPEN") < hist.index("FIXED")
    )


def _detect_finding_oscillation(
    state: dict[str, Any], findings: list[dict[str, Any]]
) -> str | None:
    prior_states = _collect_prior_finding_statuses(state)
    for item in findings:
        if item["status"] == "OPEN" and _is_oscillating_history(
            prior_states.get(item["fingerprint"], [])
        ):
            return f"FINDING_OSCILLATION:{item['fingerprint']}:{item['file']}"
    return None


def _detect_any_cycle(
    state: dict[str, Any],
    snapshot: tuple[
        str | None, str | None, dict[str, str], dict[str, dict[str, list[str]]]
    ],
    findings: list[dict[str, Any]],
    override_poc: str | None,
) -> str | None:
    commit_sha, tree_sha, file_blobs, file_hunks = snapshot
    if not override_poc:
        git_cycle = _detect_tree_or_blob_cycle(state, commit_sha, tree_sha, file_blobs)
        if git_cycle:
            return git_cycle
        hunk_cycle = _detect_hunk_reversal(state, file_hunks)
        if hunk_cycle:
            return hunk_cycle
    return _detect_finding_oscillation(state, findings)


def _pick_opt(primary: str | None, fallback: Any) -> str | None:
    return primary if primary is not None else (str(fallback) if fallback else None)


def _extract_dict_round_input(
    raw: dict[str, Any], args: argparse.Namespace
) -> tuple[list[Any], str, str | None, str | None]:
    findings = raw.get("findings")
    if not isinstance(findings, list):
        raise ConvergenceInputError(
            "INVALID_ROUND_INPUT", "Dict de ronda sin lista 'findings'."
        )
    wave = (_pick_opt(args.wave, raw.get("wave")) or "NONE").upper()
    return (
        findings,
        wave,
        _pick_opt(args.commit_sha, raw.get("commit_sha")),
        _pick_opt(args.override_poc, raw.get("override_poc")),
    )


def _extract_round_input(
    args: argparse.Namespace, workspace: Path
) -> tuple[list[Any], str, str | None, str | None]:
    raw = _load_json_input(workspace, args.findings_file)
    if isinstance(raw, list):
        return (
            raw,
            (args.wave or "AUDIT_ONLY").upper(),
            args.commit_sha,
            args.override_poc,
        )
    if not isinstance(raw, dict):
        raise ConvergenceInputError(
            "INVALID_ROUND_INPUT", "Se esperaba lista o dict con 'findings'."
        )
    return _extract_dict_round_input(raw, args)


def _build_round_entry(
    state: dict[str, Any],
    wave: str,
    snapshot: tuple[
        str | None, str | None, dict[str, str], dict[str, dict[str, list[str]]]
    ],
    findings: list[dict[str, Any]],
    breaker: str | None,
) -> dict[str, Any]:
    commit_sha, tree_sha, file_blobs, file_hunks = snapshot
    round_status = (
        "CYCLE_DETECTED"
        if breaker
        else ("AUDIT_ONLY" if state["audit_only"] else "COMMITTED")
    )
    return {
        "round_number": len(state["rounds"]) + 1,
        "status": round_status,
        "wave": "AUDIT_ONLY" if state["audit_only"] else wave,
        "commit_sha": commit_sha,
        "tree_sha": tree_sha,
        "file_blobs": file_blobs,
        "file_hunks": file_hunks,
        "findings": findings,
        "report_path": None,
        "failure_reason": breaker,
        "recorded_at": _utc_now(),
    }


def cmd_record_round(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Registra una ronda, extrae hashes/hunks Git y verifica anti-ping-pong."""
    workspace = _resolve_workspace(args.workspace)
    state_path, state = _load_state(workspace, args.state_path)
    raw_findings, wave, commit_ref, override_poc = _extract_round_input(args, workspace)
    if wave not in VALID_WAVES:
        raise ConvergenceInputError("INVALID_WAVE", f"wave inválida: {wave}")
    locked = _locked_topic_keys(state)
    findings = [_normalize_single_finding(item, locked) for item in raw_findings]
    snapshot = _collect_git_round_snapshot(workspace, state, commit_ref)
    breaker = _detect_any_cycle(state, snapshot, findings, override_poc)
    entry = _build_round_entry(state, wave, snapshot, findings, breaker)
    state["rounds"].append(entry)
    if breaker:
        state["status"] = "CYCLE_DETECTED"
        state["breaker_reason"] = breaker
        _save_state(state_path, state)
        return EXIT_BREAKER_42, {
            "ok": False,
            "status": "CYCLE_DETECTED",
            "breaker_reason": breaker,
            "round": entry,
        }
    state["consecutive_failed_rounds"] = 0
    if wave == "LOW":
        state["low_pass_done"] = True
    state["status"] = "IN_PROGRESS"
    _save_state(state_path, state)
    return EXIT_OK, {"ok": True, "status": entry["status"], "round": entry}


def _build_failed_round_entry(round_num: int, wave: str, reason: str) -> dict[str, Any]:
    return {
        "round_number": round_num,
        "status": "FAILED_ROUND",
        "wave": wave,
        "commit_sha": None,
        "tree_sha": None,
        "file_blobs": {},
        "file_hunks": {},
        "findings": [],
        "report_path": None,
        "failure_reason": reason,
        "recorded_at": _utc_now(),
    }


def _validate_failed_round_args(args: argparse.Namespace) -> tuple[str, str]:
    reason = _clean_text(args.reason, max_len=1000)
    wave = str(args.wave or "NONE").upper()
    if not reason or wave not in VALID_WAVES:
        raise ConvergenceInputError("INVALID_FAILED_ROUND", "reason o wave inválido.")
    return reason, wave


def cmd_record_failed_round(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Registra una vuelta fallida revertida; permite máx. 1 reintento consecutivo."""
    workspace = _resolve_workspace(args.workspace)
    state_path, state = _load_state(workspace, args.state_path)
    reason, wave = _validate_failed_round_args(args)
    state["failed_rounds_count"] += 1
    state["consecutive_failed_rounds"] += 1
    state["rounds"].append(
        _build_failed_round_entry(len(state["rounds"]) + 1, wave, reason)
    )
    retry_allowed = state["consecutive_failed_rounds"] <= 1
    if not retry_allowed:
        state["status"] = "STOP_FAILED"
        state["breaker_reason"] = f"MAX_FAILED_ROUND_RETRIES_EXCEEDED:{reason[:200]}"
    _save_state(state_path, state)
    return (EXIT_OK if retry_allowed else EXIT_STOP_FAILED), {
        "ok": retry_allowed,
        "status": state["status"],
        "retry_allowed": retry_allowed,
        "consecutive_failed_rounds": state["consecutive_failed_rounds"],
    }


def _bump_open_severity(counts: dict[str, int], severity: str) -> None:
    if severity in ("CRITICAL", "HIGH"):
        counts["critical_high"] += 1
    elif severity == "MEDIUM":
        counts["medium"] += 1
    else:
        counts["low"] += 1


def _count_findings(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"critical_high": 0, "medium": 0, "low": 0, "unfixable": 0, "deferred": 0}
    for item in findings:
        st = item["status"]
        if st == "OPEN":
            _bump_open_severity(counts, item["severity"])
        elif st == "UNFIXABLE_ACCEPTED":
            counts["unfixable"] += 1
        elif st == "DEFERRED_HUMAN":
            counts["deferred"] += 1
    return counts


def _select_next_wave(counts: dict[str, int], low_pass_done: bool) -> str:
    if counts["critical_high"] > 0:
        return "CRITICAL_HIGH"
    if counts["medium"] > 0:
        return "MEDIUM"
    if counts["low"] > 0 and not low_pass_done:
        return "LOW"
    return "NONE"


def _evaluate_terminal_blocker(state: dict[str, Any]) -> tuple[int, str] | None:
    if state["status"] == "CYCLE_DETECTED":
        return EXIT_BREAKER_42, "CYCLE_DETECTED"
    if state["status"] == "STOP_FAILED" or state["consecutive_failed_rounds"] > 1:
        return EXIT_STOP_FAILED, "STOP_FAILED"
    return None


def _has_residual_findings(counts: dict[str, int]) -> bool:
    return bool(counts["unfixable"] or counts["deferred"] or counts["low"])


def _evaluate_active_rounds(
    state: dict[str, Any], valid_rounds: list[dict[str, Any]]
) -> tuple[int, str, str, dict[str, int]]:
    counts = _count_findings(valid_rounds[-1]["findings"])
    if state["audit_only"]:
        return EXIT_OK, "AUDIT_ONLY_COMPLETE", "NONE", counts
    next_wave = _select_next_wave(counts, bool(state["low_pass_done"]))
    if next_wave == "NONE":
        final_status = (
            "STABLE_RESIDUAL" if _has_residual_findings(counts) else "CONVERGED"
        )
        return EXIT_OK, final_status, "NONE", counts
    if len(valid_rounds) >= int(state["max_rounds"]):
        return EXIT_OK, "MAX_ROUNDS", "NONE", counts
    return EXIT_OK, "CONTINUE", next_wave, counts


def _evaluate_decision(state: dict[str, Any]) -> tuple[int, str, str, dict[str, int]]:
    blocker = _evaluate_terminal_blocker(state)
    if blocker is not None:
        return blocker[0], blocker[1], "NONE", {}
    valid_rounds = [
        r for r in state["rounds"] if r["status"] in ("COMMITTED", "AUDIT_ONLY")
    ]
    if not valid_rounds:
        return EXIT_OK, "CONTINUE", "CRITICAL_HIGH", {}
    return _evaluate_active_rounds(state, valid_rounds)


def cmd_decide(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Evalúa de forma determinista el siguiente paso o estado terminal del loop."""
    workspace = _resolve_workspace(args.workspace)
    state_path, state = _load_state(workspace, args.state_path)
    rc, decision, next_wave, counts = _evaluate_decision(state)
    if decision in TERMINAL_STATUSES:
        state["status"] = decision
    _save_state(state_path, state)
    return rc, {
        "ok": rc == EXIT_OK,
        "decision": decision,
        "next_wave": next_wave,
        "counts": counts,
        "rounds_completed": len(
            [r for r in state["rounds"] if r["status"] == "COMMITTED"]
        ),
        "max_rounds": state["max_rounds"],
        "breaker_reason": state["breaker_reason"],
    }


def _render_round_markdown(state: dict[str, Any], rnd: dict[str, Any]) -> str:
    lines = [
        f"# Convergence Loop Report — Round {rnd['round_number']} "
        f"(`{state['run_id']}`)",
        "",
        f"- **Branch:** `{state['work_branch']}` | **Wave:** `{rnd['wave']}` "
        f"| **Status:** `{rnd['status']}`",
        f"- **Commit:** `{rnd['commit_sha'] or 'N/A'}` "
        f"| **Tree:** `{rnd['tree_sha'] or 'N/A'}`",
        "",
        "## Findings",
        "",
        "| Fingerprint | Axis | Severity | Status | File | Summary |",
        "| :--- | :--- | :---: | :---: | :--- | :--- |",
    ]
    rows = [
        f"| `{it['fingerprint']}` | `{it['axis']}` | `{it['severity']}` "
        f"| `{it['status']}` | `{it['file']}` | {it['summary']} |"
        for it in rnd["findings"]
    ]
    lines.extend(rows or ["| — | — | — | — | — | No findings recorded |"])
    return redact_secrets("\n".join(lines) + "\n")


def _render_final_markdown(state: dict[str, Any]) -> str:
    lines = [
        f"# Convergence Loop Final Report (`{state['run_id']}`)",
        "",
        f"- **Final Status:** `{state['status']}` "
        f"| **Work Branch:** `{state['work_branch']}`",
        f"- **Rounds Recorded:** `{len(state['rounds'])}` / `{state['max_rounds']}` "
        f"| **Failed Rounds:** `{state['failed_rounds_count']}`",
        f"- **Breaker Reason:** `{state['breaker_reason'] or 'None'}`",
        "",
        "## Decision Ledger",
        "",
        "| Topic Key | Category | Resolver | Status | Decision |",
        "| :--- | :--- | :---: | :---: | :--- |",
    ]
    rows = [
        f"| `{d['topic_key']}` | `{d['category']}` | `{d['resolver']}` "
        f"| `{d['status']}` | {d['decision']} |"
        for d in state["decisions"]
    ]
    lines.extend(rows or ["| — | — | — | — | No ledger decisions recorded |"])
    return redact_secrets("\n".join(lines) + "\n")


def _find_round_or_fail(state: dict[str, Any], round_num: int | None) -> dict[str, Any]:
    if round_num is None:
        raise ConvergenceInputError(
            "MISSING_TARGET", "Especifique --round N o --final."
        )
    rounds: list[dict[str, Any]] = state["rounds"]
    for rnd in rounds:
        if rnd["round_number"] == round_num:
            return rnd
    raise ConvergenceInputError("ROUND_NOT_FOUND", f"Ronda {round_num} no encontrada.")


def cmd_render_report(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Genera informe Markdown redactado en .agents/artifacts/convergence/<run-id>/."""
    workspace = _resolve_workspace(args.workspace)
    state_path, state = _load_state(workspace, args.state_path)
    out_dir = workspace / REPORTS_REL_DIR / state["run_id"]
    _assert_no_symlink_under(workspace, out_dir)
    if args.final:
        report_file = out_dir / "final-report.md"
        _assert_no_symlink_under(workspace, report_file)
        atomic_write_text(report_file, _render_final_markdown(state), mode=0o644)
        return EXIT_OK, {"ok": True, "report_path": str(report_file)}
    rnd = _find_round_or_fail(state, args.round)
    report_file = out_dir / f"round-{rnd['round_number']:02d}.md"
    _assert_no_symlink_under(workspace, report_file)
    atomic_write_text(report_file, _render_round_markdown(state, rnd), mode=0o644)
    rnd["report_path"] = report_file.relative_to(workspace).as_posix()
    _save_state(state_path, state)
    return EXIT_OK, {"ok": True, "report_path": str(report_file)}


def cmd_status(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Devuelve resumen compacto del estado actual del loop."""
    workspace = _resolve_workspace(args.workspace)
    _, state = _load_state(workspace, args.state_path)
    return EXIT_OK, {
        "ok": True,
        "run_id": state["run_id"],
        "status": state["status"],
        "work_branch": state["work_branch"],
        "rounds_recorded": len(state["rounds"]),
        "max_rounds": state["max_rounds"],
        "decisions_count": len(state["decisions"]),
        "breaker_reason": state["breaker_reason"],
    }


def _add_common_args(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--workspace", default=".", help="Ruta raíz del repositorio.")
    sub.add_argument(
        "--state-path", default=None, help="Ruta opcional del estado JSON."
    )
    sub.add_argument("--json", action="store_true", help="Salida estructurada JSON.")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="QA-11X Convergence Loop State Controller"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_init = subparsers.add_parser("init")
    _add_common_args(p_init)
    p_init.add_argument("--run-id", default=None)
    p_init.add_argument("--max-rounds", type=int, default=DEFAULT_MAX_ROUNDS)
    p_init.add_argument("--audit-only", action="store_true")
    p_init.add_argument("--on-missing-curia", choices=("defer", "ask"), default="defer")
    p_init.add_argument("--include-pending-roadmap", action="store_true")

    p_base = subparsers.add_parser("record-baseline")
    _add_common_args(p_base)
    p_base.add_argument("--input", default=None)
    p_base.add_argument("--changelog-scope", default=None)
    p_base.add_argument("--roadmap-status", default=None)
    p_base.add_argument("--active-spec", action="append", default=[])
    p_base.add_argument("--draft-pending-spec", action="append", default=[])
    p_base.add_argument("--out-of-scope-guard", action="append", default=[])

    p_dec = subparsers.add_parser("record-decision")
    _add_common_args(p_dec)
    p_dec.add_argument("--input", "--decision-file", dest="input", default=None)
    p_dec.add_argument("--topic-key", default=None)
    p_dec.add_argument("--category", default=None)
    p_dec.add_argument("--decision", default=None)
    p_dec.add_argument("--rationale", default=None)
    p_dec.add_argument("--resolver", default="curia")
    p_dec.add_argument("--affected-file", action="append", default=[])
    p_dec.add_argument("--override-poc", default=None)
    p_dec.add_argument("--human-attestation", default=None)

    p_rnd = subparsers.add_parser("record-round")
    _add_common_args(p_rnd)
    p_rnd.add_argument("--findings-file", required=True)
    p_rnd.add_argument("--wave", default=None)
    p_rnd.add_argument("--commit-sha", default=None)
    p_rnd.add_argument("--override-poc", default=None)

    p_fail = subparsers.add_parser("record-failed-round")
    _add_common_args(p_fail)
    p_fail.add_argument("--reason", required=True)
    p_fail.add_argument("--wave", default="NONE")

    p_decide = subparsers.add_parser("decide")
    _add_common_args(p_decide)

    p_rep = subparsers.add_parser("render-report")
    _add_common_args(p_rep)
    p_rep.add_argument("--round", type=int, default=None)
    p_rep.add_argument("--final", action="store_true")

    p_st = subparsers.add_parser("status")
    _add_common_args(p_st)
    return parser


_DISPATCH = {
    "init": cmd_init,
    "record-baseline": cmd_record_baseline,
    "record-decision": cmd_record_decision,
    "record-round": cmd_record_round,
    "record-failed-round": cmd_record_failed_round,
    "decide": cmd_decide,
    "render-report": cmd_render_report,
    "status": cmd_status,
}


def main(argv: list[str] | None = None) -> int:
    """Punto de entrada CLI determinista."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        rc, payload = _DISPATCH[args.command](args)
    except ConvergenceBreakerError as exc:
        rc, payload = (
            EXIT_BREAKER_42,
            {"ok": False, "error": exc.code, "message": exc.message},
        )
    except ConvergenceInputError as exc:
        rc, payload = (
            EXIT_CLI_ERROR,
            {"ok": False, "error": exc.code, "message": exc.message},
        )
    print(json.dumps(payload, ensure_ascii=False))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
