#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Motor determinista IRV, desempate unico y exportacion de actas para qa-11x-curia."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from _common import (  # noqa: E402
    atomic_write_json,
    atomic_write_text,
    load_json_no_duplicate_keys,
    redact_secrets,
    strip_ansi,
)

EXIT_OK = 0
EXIT_CLI_ERROR = 2
EXIT_TIE_BREAKER = 10
EXIT_LOCKED_CONFLICT = 42

SCHEMA_VERSION = "1.0"
MIN_QUORUM = 3
MIN_COALITION_CONFIDENCE = 0.60
MAX_ARBITER_COUNT = 1

CACHE_REL_DIR = Path(".agents/.cache/curia")
ARTIFACTS_REL_DIR = Path(".agents/artifacts/curia")

SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
OPTION_SOURCE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
TOPIC_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._:/-]{1,127}$")
RECOMMENDED_TAG_RE = re.compile(
    r"\s*(?:\(\s*recommended\s*\)|\[\s*recommended\s*\]|recommended\s*:)\s*",
    re.IGNORECASE,
)

VALID_MODES: frozenset[str] = frozenset({"loop", "manual"})
VALID_PANEL_SIZES: frozenset[int] = frozenset({3, 5})
VALID_CATEGORIES: frozenset[str] = frozenset(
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
DRAFT_ONLY_CATEGORIES: frozenset[str] = frozenset({"DELTA_SPEC", "PHASE0_RATIFICATION"})
DRAFT_ONLY_SPEC_ACTIONS: frozenset[str] = frozenset(
    {
        "NEW_SPEC",
        "BACKFILL_AS_BUILT",
        "PHASE0_RATIFICATION",
        "DELTA_SPEC",
        "PROMOTE_DRAFT_TO_APPROVED",
    }
)
VALID_VETO_TYPES: frozenset[str] = frozenset(
    {"SECURITY_STIG_CVE", "DATA_LOSS", "REPRODUCIBLE_REGRESSION"}
)
DEFAULT_SEATS_3: tuple[str, ...] = (
    "spec-guardian",
    "security-skeptic",
    "pragmatic-maintainer",
)
DEFAULT_SEATS_5: tuple[str, ...] = (
    "spec-guardian",
    "security-skeptic",
    "pragmatic-maintainer",
    "real-world-qa",
    "domain-specialist",
)
SEAT_ID_REDACT_RE = re.compile(
    r"\b(?:spec-guardian|security-skeptic|pragmatic-maintainer|real-world-qa|domain-specialist|curia-arbiter)\b",
    re.IGNORECASE,
)
POLICY_BYPASS_KEYS: frozenset[str] = frozenset(
    {
        "override_veto",
        "bypass_git_gate",
        "promote_draft_to_approved",
        "force_approve_draft",
    }
)


class CuriaInputError(ValueError):
    """Error de entrada, esquema, politica o seguridad de ruta (exit 2)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class CuriaLockedConflictError(RuntimeError):
    """Conflicto contra decision LOCKED sin override_poc reproducible (exit 42)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_text(value: Any, *, max_len: int = 1000) -> str:
    raw = strip_ansi(str(value or ""))
    return redact_secrets(raw).replace("\r", " ").replace("\n", " ").strip()[:max_len]


def _strip_recommendation_bias(text: str) -> str:
    cleaned = RECOMMENDED_TAG_RE.sub(" ", text)
    return re.sub(r"\s{2,}", " ", cleaned).strip()


def _resolve_workspace(raw_ws: str) -> Path:
    ws = Path(raw_ws)
    if ws.is_symlink() or not ws.exists() or not ws.is_dir():
        raise CuriaInputError("INVALID_WORKSPACE", f"Workspace invalido: {raw_ws}")
    return ws.resolve()


def _assert_no_symlink_under(base: Path, target: Path) -> None:
    base_abs = Path(os.path.abspath(base))
    target_abs = Path(os.path.abspath(target))
    try:
        rel_parts = target_abs.relative_to(base_abs).parts
    except ValueError as exc:
        raise CuriaInputError(
            "PATH_TRAVERSAL", f"Ruta fuera del workspace: {target}"
        ) from exc
    cursor = base_abs
    for part in rel_parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise CuriaInputError(
                "SYMLINK_REJECTED", f"Symlink rechazado por seguridad: {cursor}"
            )


def _resolve_contained_path(workspace: Path, raw_path: str) -> Path:
    if not raw_path or "\0" in raw_path:
        raise CuriaInputError("INVALID_PATH", "Ruta vacia o con byte nulo.")
    candidate = Path(raw_path)
    joined = candidate if candidate.is_absolute() else (workspace / candidate)
    _assert_no_symlink_under(workspace, joined)
    return joined.resolve()


def _load_strict_json(workspace: Path, raw_path: str) -> Any:
    path = _resolve_contained_path(workspace, raw_path)
    if not path.is_file():
        raise CuriaInputError("MISSING_FILE", f"Archivo JSON no encontrado: {raw_path}")
    try:
        return load_json_no_duplicate_keys(path)
    except (OSError, ValueError) as exc:
        raise CuriaInputError(
            "INVALID_JSON", f"JSON invalido o claves duplicadas: {exc}"
        ) from exc


def _validate_id(raw: str, label: str) -> str:
    clean = str(raw or "").strip()
    if not SAFE_ID_RE.match(clean):
        raise CuriaInputError("INVALID_ID", f"{label} invalido: {raw!r}")
    return clean


def _session_cache_dir(workspace: Path, session_id: str) -> Path:
    clean_id = _validate_id(session_id, "session_id")
    target = _resolve_contained_path(workspace, str(CACHE_REL_DIR / clean_id))
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(target, 0o700)
    return target


def _session_artifact_path(
    workspace: Path, session_id: str, raw_out: str | None
) -> Path:
    clean_id = _validate_id(session_id, "session_id")
    rel = raw_out or str(ARTIFACTS_REL_DIR / clean_id / "acta.md")
    return _resolve_contained_path(workspace, rel)


def _check_policy_bypass_fields(obj: dict[str, Any]) -> None:
    for key in POLICY_BYPASS_KEYS:
        if obj.get(key) is True:
            raise CuriaInputError(
                "POLICY_BYPASS_REJECTED",
                f"Bandera prohibida de evasion de politica detectada: {key}",
            )


def _clean_str_list(raw: Any, *, max_len: int = 500) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw:
        cleaned = _clean_text(item, max_len=max_len)
        if cleaned:
            out.append(cleaned)
    return out


def _normalize_option(idx: int, raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise CuriaInputError("INVALID_OPTION", "Cada opcion debe ser un objeto JSON.")
    source_id = str(raw.get("id") or f"OPT-{chr(65 + idx)}").strip()
    if not OPTION_SOURCE_ID_RE.match(source_id):
        raise CuriaInputError(
            "INVALID_OPTION_ID", f"id de opcion invalido: {source_id!r}"
        )
    title = _strip_recommendation_bias(_clean_text(raw.get("title"), max_len=240))
    if not title:
        raise CuriaInputError("INVALID_OPTION", f"Opcion sin titulo: {source_id}")
    blind_id = f"OPT-{chr(65 + idx)}" if idx < 26 else f"OPT-{idx + 1}"
    return {
        "id": blind_id,
        "source_id": source_id,
        "title": title,
        "pros": [
            _strip_recommendation_bias(p) for p in _clean_str_list(raw.get("pros", []))
        ],
        "cons": [
            _strip_recommendation_bias(c) for c in _clean_str_list(raw.get("cons", []))
        ],
        "breaking": bool(raw.get("breaking", False)),
    }


def _normalize_spec_action_type(raw: Any) -> str | None:
    if raw is None or str(raw).strip() == "":
        return None
    val = str(raw).strip().upper()
    if val not in DRAFT_ONLY_SPEC_ACTIONS:
        raise CuriaInputError(
            "INVALID_SPEC_ACTION", f"spec_action_type invalido: {val}"
        )
    return val


def _parse_strict_bool(val: Any, field: str) -> bool:
    if not isinstance(val, bool):
        raise CuriaInputError("INVALID_DILEMMA", f"{field} debe ser booleano estricto.")
    return val


def _validate_dilemma_core(raw: dict[str, Any], idx: int) -> tuple[str, str, str, str]:
    dilemma_id = _validate_id(
        str(raw.get("dilemma_id") or f"D-{idx + 1:02d}"), "dilemma_id"
    )
    topic_key = str(raw.get("topic_key") or "").strip()
    category = str(raw.get("category") or "").strip()
    if not TOPIC_KEY_RE.match(topic_key) or category not in VALID_CATEGORIES:
        raise CuriaInputError(
            "INVALID_DILEMMA", "topic_key o category invalido en dilema."
        )
    summary = _strip_recommendation_bias(_clean_text(raw.get("summary"), max_len=1000))
    if not summary:
        raise CuriaInputError("INVALID_DILEMMA", "summary vacio en dilema.")
    return dilemma_id, topic_key, category, summary


def _normalize_dilemma(idx: int, raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise CuriaInputError("INVALID_DILEMMA", "Cada dilema debe ser objeto JSON.")
    _check_policy_bypass_fields(raw)
    dilemma_id, topic_key, category, summary = _validate_dilemma_core(raw, idx)
    raw_options = raw.get("options")
    if not isinstance(raw_options, list) or len(raw_options) < 2:
        raise CuriaInputError(
            "INVALID_OPTIONS", "Cada dilema requiere al menos 2 opciones."
        )
    evidence = _clean_text(raw.get("evidence"), max_len=2000)
    if not evidence:
        raise CuriaInputError("INVALID_DILEMMA", "evidence vacio en dilema.")
    override_poc = _clean_text(raw.get("override_poc"), max_len=2000) or None
    non_delegable = _clean_text(raw.get("non_delegable_reason"), max_len=500) or None
    return {
        "dilemma_id": dilemma_id,
        "topic_key": topic_key,
        "category": category,
        "summary": summary,
        "options": [_normalize_option(i, opt) for i, opt in enumerate(raw_options)],
        "evidence": evidence,
        "spec_refs": _clean_str_list(raw.get("spec_refs", []), max_len=256),
        "roadmap_refs": _clean_str_list(raw.get("roadmap_refs", []), max_len=256),
        "affected_files": _clean_str_list(raw.get("affected_files", []), max_len=512),
        "requires_human_only": _parse_strict_bool(
            raw.get("requires_human_only", False), "requires_human_only"
        ),
        "spec_action_type": _normalize_spec_action_type(raw.get("spec_action_type")),
        "non_delegable_reason": non_delegable,
        "override_poc": override_poc,
    }


def _load_locked_topics(workspace: Path, ledger_path: str | None) -> set[str]:
    if not ledger_path:
        return set()
    raw = _load_strict_json(workspace, ledger_path)
    items = raw.get("decisions", []) if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise CuriaInputError(
            "INVALID_LEDGER", "Ledger invalido: se esperaba lista o dict.decisions."
        )
    return {
        str(entry["topic_key"])
        for entry in items
        if isinstance(entry, dict)
        and entry.get("status") == "LOCKED"
        and entry.get("topic_key")
    }


def _check_locked_topics(
    dilemmas: list[dict[str, Any]], locked_topics: set[str]
) -> None:
    for item in dilemmas:
        if item["topic_key"] in locked_topics and not item.get("override_poc"):
            raise CuriaLockedConflictError(
                "LOCKED_DECISION_CONFLICT",
                f"Intento de reabrir LOCKED '{item['topic_key']}' sin override_poc.",
            )


def _extract_raw_dilemmas(raw: Any) -> list[Any]:
    if not isinstance(raw, dict):
        raise CuriaInputError(
            "INVALID_INPUT", "Entrada de docket debe ser objeto JSON."
        )
    if raw.get("kind") == "request" and isinstance(raw.get("payload"), dict):
        return [raw["payload"]]
    if isinstance(raw.get("dilemmas"), list) and raw["dilemmas"]:
        return list(raw["dilemmas"])
    if "topic_key" in raw and "options" in raw:
        return [raw]
    raise CuriaInputError(
        "INVALID_INPUT", "Entrada sin 'payload' (request), 'dilemmas' ni dilema."
    )


def _parse_bool_flag(raw: str | None, default: bool) -> bool:
    if raw is None:
        return default
    lowered = raw.strip().lower()
    if lowered in ("1", "true", "yes"):
        return True
    if lowered in ("0", "false", "no"):
        return False
    raise CuriaInputError("INVALID_BOOL", f"Valor booleano invalido: {raw!r}")


def _resolve_panel_size(cli_val: int | None, raw_dict: dict[str, Any]) -> int:
    val = cli_val if cli_val is not None else raw_dict.get("panel_size", 3)
    if (
        not isinstance(val, int)
        or isinstance(val, bool)
        or val not in VALID_PANEL_SIZES
    ):
        raise CuriaInputError(
            "INVALID_PANEL_SIZE", f"panel_size debe ser 3 o 5, recibido: {val!r}"
        )
    return val


def _sha256_canonical(obj: Any) -> str:
    payload = json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _compute_docket_sha256(docket: dict[str, Any]) -> str:
    return _sha256_canonical(
        {
            "session_id": docket.get("session_id"),
            "mode": docket.get("mode"),
            "panel_size": docket.get("panel_size"),
            "seats": docket.get("seats"),
            "subagent_capable": docket.get("subagent_capable"),
            "dilemmas": docket.get("dilemmas"),
        }
    )


def _compute_ballot_sha256(ballot: dict[str, Any]) -> str:
    return _sha256_canonical(
        {k: v for k, v in ballot.items() if k != "ballot_sha256"}
    )


def _compute_verdict_integrity_sha256(verdict: dict[str, Any]) -> str:
    return _sha256_canonical(
        {
            "session_id": verdict.get("session_id"),
            "dilemma_id": verdict.get("dilemma_id"),
            "topic_key": verdict.get("topic_key"),
            "category": verdict.get("category"),
            "status": verdict.get("status"),
            "chosen_option_id": verdict.get("chosen_option_id"),
            "decision": verdict.get("decision"),
            "confidence": verdict.get("confidence"),
            "arbiter_count": verdict.get("arbiter_count"),
            "arbiter_verdict": verdict.get("arbiter_verdict"),
            "docket_sha256": verdict.get("docket_sha256"),
        }
    )


def _verify_docket_integrity(docket: dict[str, Any]) -> str:
    computed = _compute_docket_sha256(docket)
    stored = docket.get("docket_sha256")
    if stored is not None and stored != computed:
        raise CuriaInputError(
            "DOCKET_TAMPERED",
            "Integridad SHA-256 de docket.json comprometida (posible manipulacion).",
        )
    return computed


def _verify_verdict_integrity(verdict: dict[str, Any]) -> None:
    stored = verdict.get("session_integrity_sha256")
    if stored is None:
        return
    if stored != _compute_verdict_integrity_sha256(verdict):
        raise CuriaInputError(
            "VERDICT_TAMPERED",
            "Integridad SHA-256 de verdict.json comprometida (posible manipulacion).",
        )


def cmd_prepare_docket(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Normaliza un docket ciego (DecisionRequest o lote) y valida ledger LOCKED."""
    workspace = _resolve_workspace(args.workspace)
    raw = _load_strict_json(workspace, args.input)
    raw_dilemmas = _extract_raw_dilemmas(raw)
    mode = str(args.mode or raw.get("mode") or "loop").strip().lower()
    if mode not in VALID_MODES:
        raise CuriaInputError("INVALID_MODE", f"mode invalido: {mode!r}")
    panel_size = _resolve_panel_size(args.panel_size, raw)
    subagent_capable = _parse_bool_flag(
        args.subagent_capable, bool(raw.get("subagent_capable", True))
    )
    dilemmas = [_normalize_dilemma(i, item) for i, item in enumerate(raw_dilemmas)]
    _check_locked_topics(dilemmas, _load_locked_topics(workspace, args.ledger))
    seats = list(DEFAULT_SEATS_3 if panel_size == 3 else DEFAULT_SEATS_5)
    session_dir = _session_cache_dir(workspace, args.session_id)
    docket = {
        "schema_version": SCHEMA_VERSION,
        "kind": "docket",
        "session_id": _validate_id(args.session_id, "session_id"),
        "mode": mode,
        "panel_size": panel_size,
        "seats": seats,
        "subagent_capable": subagent_capable,
        "dilemmas": dilemmas,
        "created_at": _utc_now(),
    }
    docket["docket_sha256"] = _compute_docket_sha256(docket)
    docket_path = session_dir / "docket.json"
    atomic_write_json(docket_path, docket, mode=0o600)
    return EXIT_OK, {"ok": True, "docket_path": str(docket_path), "docket": docket}


def _select_dilemma(docket: dict[str, Any], dilemma_id: str | None) -> dict[str, Any]:
    dilemmas: list[dict[str, Any]] = docket["dilemmas"]
    if not dilemma_id:
        return dilemmas[0]
    for item in dilemmas:
        if item["dilemma_id"] == dilemma_id:
            return item
    raise CuriaInputError(
        "UNKNOWN_DILEMMA", f"dilemma_id no encontrado en docket: {dilemma_id}"
    )


def _validate_confidence(raw: Any) -> float | None:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    val = float(raw)
    return val if 0.0 <= val <= 1.0 else None


def _normalize_veto(raw: Any) -> dict[str, str] | None:
    if not isinstance(raw, dict):
        return None
    vtype = str(raw.get("type") or "").strip().upper()
    ev_ref = _clean_text(raw.get("evidence_ref"), max_len=256)
    mech = _clean_text(raw.get("mechanism"), max_len=1000)
    if vtype in VALID_VETO_TYPES and ev_ref and mech:
        return {"type": vtype, "evidence_ref": ev_ref, "mechanism": mech}
    return None


def _validate_rank_order(raw_rank: Any, allowed_choices: set[str]) -> list[str]:
    if not isinstance(raw_rank, list):
        return []
    out: list[str] = []
    for item in raw_rank:
        choice = str(item or "").strip()
        if choice in allowed_choices and choice not in out:
            out.append(choice)
    return out


def _parse_single_ballot(
    raw: Any, allowed_seats: set[str], allowed_choices: set[str]
) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    _check_policy_bypass_fields(raw)
    seat = str(raw.get("seat_id") or "").strip()
    rank = _validate_rank_order(raw.get("rank_order"), allowed_choices)
    conf = _validate_confidence(raw.get("confidence"))
    refs = _clean_str_list(raw.get("evidence_refs"), max_len=256)
    counter = _clean_text(raw.get("strongest_counterargument"), max_len=1000)
    rationale = _clean_text(raw.get("rationale"), max_len=2000)
    if (
        seat not in allowed_seats
        or not rank
        or conf is None
        or not refs
        or not counter
        or not rationale
    ):
        return None
    return {
        "seat_id": seat,
        "rank_order": rank,
        "confidence": round(conf, 4),
        "evidence_refs": refs,
        "strongest_counterargument": counter,
        "rationale": rationale,
        "blocking_objection": _normalize_veto(raw.get("blocking_objection")),
    }


def _partition_ballots(
    raw_ballots: list[Any], seats: list[str], option_ids: set[str]
) -> tuple[list[dict[str, Any]], int]:
    allowed_seats = set(seats)
    allowed_choices = set(option_ids) | {"ESCALATE_TO_HUMAN"}
    seen_seats: set[str] = set()
    valid: list[dict[str, Any]] = []
    excluded = 0
    for item in raw_ballots:
        parsed = _parse_single_ballot(item, allowed_seats, allowed_choices)
        if parsed is None or parsed["seat_id"] in seen_seats:
            excluded += 1
            continue
        seen_seats.add(parsed["seat_id"])
        valid.append(parsed)
    return valid, excluded


def _collect_veto_and_vote_reasons(
    valid_ballots: list[dict[str, Any]],
) -> list[str]:
    reasons: list[str] = []
    for ballot in valid_ballots:
        veto = ballot.get("blocking_objection")
        if veto:
            reasons.append(
                f"EVIDENCE_BACKED_VETO:{veto['type']}:{veto['evidence_ref']}"
            )
    esc_votes = sum(
        1 for b in valid_ballots if b["rank_order"][0] == "ESCALATE_TO_HUMAN"
    )
    if esc_votes >= 2:
        reasons.append(f"ESCALATION_VOTE_THRESHOLD:{esc_votes}")
    return reasons


def _collect_escalation_reasons(
    dilemma: dict[str, Any], valid_ballots: list[dict[str, Any]]
) -> tuple[list[str], bool]:
    reasons: list[str] = []
    draft_only = (
        dilemma["category"] in DRAFT_ONLY_CATEGORIES
        or dilemma["spec_action_type"] in DRAFT_ONLY_SPEC_ACTIONS
    )
    if draft_only:
        reasons.append("SPEC_DRAFT_ONLY_INVARIANT")
    if dilemma["requires_human_only"] or dilemma["category"] in HUMAN_ONLY_CATEGORIES:
        reasons.append(f"NON_DELEGABLE_CATEGORY:{dilemma['category']}")
    if dilemma.get("non_delegable_reason"):
        reasons.append(f"NON_DELEGABLE_BOUNDARY:{dilemma['non_delegable_reason']}")
    reasons.extend(_collect_veto_and_vote_reasons(valid_ballots))
    return reasons, draft_only


def _count_irv_round(
    valid_ballots: list[dict[str, Any]], active: list[str]
) -> tuple[dict[str, int], dict[str, list[dict[str, Any]]]]:
    tallies: dict[str, int] = {opt: 0 for opt in active}
    coalitions: dict[str, list[dict[str, Any]]] = {opt: [] for opt in active}
    active_set = set(active)
    for ballot in valid_ballots:
        for choice in ballot["rank_order"]:
            if choice in active_set:
                tallies[choice] += 1
                coalitions[choice].append(ballot)
                break
    return tallies, coalitions


def _run_irv(
    valid_ballots: list[dict[str, Any]], option_ids: list[str]
) -> tuple[str | None, list[str], list[dict[str, Any]], list[dict[str, Any]]]:
    active = list(option_ids)
    rounds: list[dict[str, Any]] = []
    round_num = 1
    while active:
        tallies, coalitions = _count_irv_round(valid_ballots, active)
        total_votes = sum(tallies.values())
        majority = (total_votes // 2) + 1
        winners = [
            opt for opt, cnt in tallies.items() if total_votes > 0 and cnt >= majority
        ]
        if len(winners) == 1:
            rounds.append({"round": round_num, "tallies": tallies, "eliminated": []})
            return winners[0], [], rounds, coalitions[winners[0]]
        min_votes = min(tallies.values())
        losers = [opt for opt, cnt in tallies.items() if cnt == min_votes]
        if len(losers) == len(active):
            rounds.append({"round": round_num, "tallies": tallies, "eliminated": []})
            return None, sorted(active), rounds, []
        rounds.append(
            {"round": round_num, "tallies": tallies, "eliminated": sorted(losers)}
        )
        active = [opt for opt in active if opt not in losers]
        round_num += 1
    return None, [], rounds, []


def _scrub_seat_names(text: str) -> str:
    return SEAT_ID_REDACT_RE.sub("[PANELIST]", text)


def _build_anonymized_briefs(
    dilemma: dict[str, Any],
    tied_finalists: list[str],
    valid_ballots: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    opt_by_id = {opt["id"]: opt for opt in dilemma["options"]}
    briefs: list[dict[str, Any]] = []
    for opt_id in tied_finalists:
        opt = opt_by_id[opt_id]
        supporters = [b for b in valid_ballots if opt_id in b["rank_order"][:1]]
        refs = sorted({ref for b in supporters for ref in b["evidence_refs"]})
        rationales = [_scrub_seat_names(b["rationale"]) for b in supporters]
        counters = [
            _scrub_seat_names(b["strongest_counterargument"]) for b in supporters
        ]
        briefs.append(
            {
                "option_id": opt_id,
                "title": opt["title"],
                "pros": list(opt["pros"]),
                "cons": list(opt["cons"]),
                "supporting_evidence_refs": refs,
                "supporting_rationales": rationales,
                "counterarguments": counters,
            }
        )
    return briefs


def _option_source_id(dilemma: dict[str, Any], blind_id: str | None) -> str | None:
    if not blind_id:
        return None
    for opt in dilemma["options"]:
        if opt["id"] == blind_id:
            return str(opt["source_id"])
    return None


def _option_title(dilemma: dict[str, Any], blind_id: str | None) -> str:
    for opt in dilemma["options"]:
        if opt["id"] == blind_id:
            return str(opt["title"])
    return "No option selected"


def _make_verdict_base(
    docket: dict[str, Any],
    dilemma: dict[str, Any],
    valid_count: int,
    excluded_count: int,
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "verdict",
        "session_id": docket["session_id"],
        "mode": docket["mode"],
        "dilemma_id": dilemma["dilemma_id"],
        "topic_key": dilemma["topic_key"],
        "category": dilemma["category"],
        "status": "ESCALATE_TO_HUMAN",
        "panel_size": docket["panel_size"],
        "valid_ballots_count": valid_count,
        "excluded_ballots_count": excluded_count,
        "chosen_option_id": None,
        "chosen_source_option_id": None,
        "decision": "DEFERRED_HUMAN: human decision required.",
        "rationale": "Escalated to human reviewer.",
        "confidence": 0.0,
        "escalation_reasons": [],
        "irv_rounds": [],
        "tied_finalists": [],
        "anonymized_briefs": [],
        "arbiter_count": 0,
        "arbiter_verdict": None,
        "spec_draft_only_enforced": False,
        "affected_files": list(dilemma["affected_files"]),
        "override_poc": dilemma.get("override_poc"),
        "recorded_at": _utc_now(),
    }


def _validate_ballots_envelope(
    raw: dict[str, Any],
    expected_panel_size: int,
    expected_docket_sha256: str | None,
) -> list[Any]:
    _check_policy_bypass_fields(raw)
    if (
        expected_docket_sha256 is not None
        and raw.get("docket_sha256") is not None
        and str(raw.get("docket_sha256")) != expected_docket_sha256
    ):
        raise CuriaInputError(
            "BALLOT_DOCKET_MISMATCH",
            "docket_sha256 en ballots no coincide con la sesion curia activa.",
        )
    if "panel_size" in raw and raw["panel_size"] != expected_panel_size:
        raise CuriaInputError(
            "PANEL_SIZE_MISMATCH",
            f"panel_size ({raw['panel_size']}) != docket ({expected_panel_size}).",
        )
    ballots = raw.get("ballots")
    if not isinstance(ballots, list):
        raise CuriaInputError("INVALID_BALLOTS", "Objeto ballots sin lista 'ballots'.")
    return ballots


def _load_ballots_payload(
    workspace: Path,
    raw_path: str,
    expected_panel_size: int,
    expected_docket_sha256: str | None = None,
) -> list[Any]:
    raw = _load_strict_json(workspace, raw_path)
    if isinstance(raw, list):
        return raw
    if not isinstance(raw, dict):
        raise CuriaInputError(
            "INVALID_BALLOTS", "ballots debe ser lista o objeto JSON."
        )
    return _validate_ballots_envelope(
        raw, expected_panel_size, expected_docket_sha256
    )


def _finalize_irv_outcome(
    verdict: dict[str, Any],
    dilemma: dict[str, Any],
    valid_ballots: list[dict[str, Any]],
) -> int:
    option_ids = [opt["id"] for opt in dilemma["options"]]
    winner, tied, rounds, coalition = _run_irv(valid_ballots, option_ids)
    verdict["irv_rounds"] = rounds
    if winner is None:
        verdict["status"] = "TIE_BREAKER_REQUIRED"
        verdict["tied_finalists"] = tied
        verdict["anonymized_briefs"] = _build_anonymized_briefs(
            dilemma, tied, valid_ballots
        )
        verdict["decision"] = (
            f"Post-IRV tie among {', '.join(tied)}; invoke 1 curia-arbiter."
        )
        verdict["rationale"] = "Deterministic IRV ended in a genuine tie without veto."
        return EXIT_TIE_BREAKER
    mean_conf = round(
        sum(b["confidence"] for b in coalition) / max(1, len(coalition)), 4
    )
    verdict["confidence"] = mean_conf
    if mean_conf < MIN_COALITION_CONFIDENCE:
        verdict["status"] = "ESCALATE_TO_HUMAN"
        verdict["escalation_reasons"] = [f"LOW_COALITION_CONFIDENCE:{mean_conf:.2f}"]
        verdict["decision"] = "DEFERRED_HUMAN: winning coalition confidence below 0.60."
        verdict["rationale"] = f"Coalition mean confidence {mean_conf:.2f} < 0.60."
        return EXIT_OK
    verdict["status"] = "DECIDED"
    verdict["chosen_option_id"] = winner
    verdict["chosen_source_option_id"] = _option_source_id(dilemma, winner)
    verdict["decision"] = f"{winner}: {_option_title(dilemma, winner)}"
    verdict["rationale"] = " | ".join(b["rationale"] for b in coalition)[:2000]
    return EXIT_OK


def cmd_tally(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Ejecuta conteo IRV determinista, guardias fail-closed y desempate."""
    workspace = _resolve_workspace(args.workspace)
    session_dir = _session_cache_dir(workspace, args.session_id)
    docket = _load_strict_json(workspace, str(session_dir / "docket.json"))
    docket_sha256 = _verify_docket_integrity(docket)
    dilemma = _select_dilemma(docket, args.dilemma_id)
    _check_locked_topics([dilemma], _load_locked_topics(workspace, args.ledger))
    subagent_capable = _parse_bool_flag(
        args.subagent_capable, bool(docket["subagent_capable"])
    )
    raw_ballots = _load_ballots_payload(
        workspace, args.ballots, int(docket["panel_size"]), docket_sha256
    )
    option_ids = {opt["id"] for opt in dilemma["options"]}
    valid, excluded = _partition_ballots(raw_ballots, list(docket["seats"]), option_ids)
    stamped_ballots = [{**b, "ballot_sha256": _compute_ballot_sha256(b)} for b in valid]
    verdict = _make_verdict_base(docket, dilemma, len(valid), excluded)
    verdict["docket_sha256"] = docket_sha256
    atomic_write_json(
        session_dir / "ballots.json",
        {
            "schema_version": SCHEMA_VERSION,
            "kind": "ballots",
            "session_id": docket["session_id"],
            "dilemma_id": dilemma["dilemma_id"],
            "panel_size": docket["panel_size"],
            "docket_sha256": docket_sha256,
            "ballots": stamped_ballots,
        },
        mode=0o600,
    )
    rc = _compute_tally_verdict(verdict, dilemma, valid, subagent_capable)
    verdict["session_integrity_sha256"] = _compute_verdict_integrity_sha256(verdict)
    verdict_path = session_dir / "verdict.json"
    atomic_write_json(verdict_path, verdict, mode=0o600)
    return rc, {
        "ok": rc in (EXIT_OK, EXIT_TIE_BREAKER),
        "verdict_path": str(verdict_path),
        "verdict": verdict,
    }


def _compute_tally_verdict(
    verdict: dict[str, Any],
    dilemma: dict[str, Any],
    valid: list[dict[str, Any]],
    subagent_capable: bool,
) -> int:
    if not subagent_capable or len(valid) < MIN_QUORUM:
        reason = (
            "UNSUPPORTED_SUBAGENT_RUNTIME"
            if not subagent_capable
            else f"QUORUM_LOSS:{len(valid)}"
        )
        verdict["status"] = "FALLBACK_ASK_USER"
        verdict["escalation_reasons"] = [reason]
        verdict["decision"] = "FALLBACK_ASK_USER: isolated subagent quorum unavailable."
        verdict["rationale"] = (
            f"Single-context persona simulation forbidden ({reason})."
        )
        return EXIT_OK
    esc_reasons, draft_only = _collect_escalation_reasons(dilemma, valid)
    verdict["spec_draft_only_enforced"] = draft_only
    if esc_reasons:
        verdict["status"] = "ESCALATE_TO_HUMAN"
        verdict["escalation_reasons"] = esc_reasons
        verdict["decision"] = "DEFERRED_HUMAN: escalated by fail-closed policy guard."
        verdict["rationale"] = "; ".join(esc_reasons)[:2000]
        return EXIT_OK
    return _finalize_irv_outcome(verdict, dilemma, valid)


def _validate_arbiter_ballot(raw: Any, tied_finalists: list[str]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise CuriaInputError("INVALID_ARBITER", "Arbiter ballot debe ser objeto JSON.")
    _check_policy_bypass_fields(raw)
    if str(raw.get("seat_id") or "").strip() != "curia-arbiter":
        raise CuriaInputError(
            "INVALID_ARBITER_SEAT", "seat_id debe ser 'curia-arbiter'."
        )
    choice = str(raw.get("chosen_option_id") or "").strip()
    allowed = set(tied_finalists) | {"ESCALATE_TO_HUMAN"}
    if choice not in allowed:
        raise CuriaInputError(
            "INVALID_ARBITER_CHOICE",
            f"Eleccion fuera de finalistas empatados: {choice}",
        )
    conf = _validate_confidence(raw.get("confidence"))
    refs = _clean_str_list(raw.get("evidence_refs"), max_len=256)
    rationale = _clean_text(raw.get("rationale"), max_len=2000)
    if conf is None or not refs or not rationale:
        raise CuriaInputError(
            "INVALID_ARBITER", "Arbiter requiere confidence, evidence_refs y rationale."
        )
    return {
        "chosen_option_id": choice,
        "confidence": round(conf, 4),
        "evidence_refs": refs,
        "rationale": rationale,
        "blocking_objection": _normalize_veto(raw.get("blocking_objection")),
    }


def _apply_arbiter_resolution(
    verdict: dict[str, Any], dilemma: dict[str, Any], arbiter: dict[str, Any]
) -> None:
    choice = arbiter["chosen_option_id"]
    veto = arbiter["blocking_objection"]
    verdict["arbiter_count"] = int(verdict["arbiter_count"]) + 1
    verdict["arbiter_verdict"] = {
        "chosen_option_id": choice,
        "confidence": arbiter["confidence"],
        "evidence_refs": arbiter["evidence_refs"],
        "rationale": arbiter["rationale"],
    }
    verdict["confidence"] = arbiter["confidence"]
    if (
        veto
        or choice == "ESCALATE_TO_HUMAN"
        or arbiter["confidence"] < MIN_COALITION_CONFIDENCE
    ):
        verdict["status"] = "ESCALATE_TO_HUMAN"
        verdict["chosen_option_id"] = None
        verdict["chosen_source_option_id"] = None
        reason = (
            f"ARBITER_VETO:{veto['type']}"
            if veto
            else "ARBITER_ESCALATED_OR_LOW_CONFIDENCE"
        )
        verdict["escalation_reasons"] = [*verdict["escalation_reasons"], reason]
        verdict["decision"] = "DEFERRED_HUMAN: unresolved after single curia-arbiter."
        verdict["rationale"] = arbiter["rationale"]
        return
    verdict["status"] = "DECIDED"
    verdict["chosen_option_id"] = choice
    verdict["chosen_source_option_id"] = _option_source_id(dilemma, choice)
    verdict["decision"] = f"{choice}: {_option_title(dilemma, choice)}"
    verdict["rationale"] = arbiter["rationale"]


def cmd_record_arbiter(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Registra la unica resolucion permitida de curia-arbiter en empate."""
    workspace = _resolve_workspace(args.workspace)
    session_dir = _session_cache_dir(workspace, args.session_id)
    docket = _load_strict_json(workspace, str(session_dir / "docket.json"))
    _verify_docket_integrity(docket)
    verdict_path = session_dir / "verdict.json"
    verdict = _load_strict_json(workspace, str(verdict_path))
    _verify_verdict_integrity(verdict)
    if int(verdict.get("arbiter_count", 0)) >= MAX_ARBITER_COUNT:
        raise CuriaInputError(
            "ARBITER_LIMIT_EXCEEDED", "Maximo 1 invocacion de curia-arbiter permitida."
        )
    if verdict.get("status") != "TIE_BREAKER_REQUIRED":
        raise CuriaInputError(
            "ARBITER_NOT_REQUIRED",
            "El veredicto no esta en estado TIE_BREAKER_REQUIRED.",
        )
    dilemma = _select_dilemma(docket, str(verdict["dilemma_id"]))
    arbiter = _validate_arbiter_ballot(
        _load_strict_json(workspace, args.arbiter_ballot),
        list(verdict["tied_finalists"]),
    )
    _apply_arbiter_resolution(verdict, dilemma, arbiter)
    verdict["recorded_at"] = _utc_now()
    verdict["session_integrity_sha256"] = _compute_verdict_integrity_sha256(verdict)
    atomic_write_json(verdict_path, verdict, mode=0o600)
    return EXIT_OK, {"ok": True, "verdict_path": str(verdict_path), "verdict": verdict}


def _render_irv_lines(irv_rounds: list[dict[str, Any]]) -> list[str]:
    if not irv_rounds:
        return ["- _IRV not executed (early escalation or fallback)._"]
    lines: list[str] = []
    for rnd in irv_rounds:
        tally_str = ", ".join(f"`{k}`: {v}" for k, v in sorted(rnd["tallies"].items()))
        elim = ", ".join(rnd["eliminated"]) if rnd["eliminated"] else "none"
        lines.append(f"- **Round {rnd['round']}:** {tally_str} | Eliminated: `{elim}`")
    return lines


def _render_ballot_lines(ballots: list[dict[str, Any]]) -> list[str]:
    if not ballots:
        return []
    lines = ["## 3. Panelist Ballots", ""]
    for b in ballots:
        rank = " > ".join(b["rank_order"])
        rat = _clean_text(b["rationale"])
        lines.append(
            f"- **`{b['seat_id']}`** (`conf={b['confidence']:.2f}`, "
            f"rank=`{rank}`): {rat}"
        )
    lines.append("")
    return lines


def _render_arbiter_lines(verdict: dict[str, Any]) -> list[str]:
    av = verdict.get("arbiter_verdict")
    if not av:
        return []
    rat = _clean_text(av["rationale"])
    return [
        "## 4. Tie-Breaker (`curia-arbiter`)",
        "",
        f"- **Choice:** `{av['chosen_option_id']}` "
        f"(`conf={av['confidence']:.2f}`) — {rat}",
        "",
    ]


def _render_acta_markdown(
    docket: dict[str, Any], verdict: dict[str, Any], ballots: list[dict[str, Any]]
) -> str:
    dilemma = _select_dilemma(docket, str(verdict["dilemma_id"]))
    lines = [
        f"# Curia Deliberation Minutes (`{verdict['session_id']}`)",
        "",
        f"- **Mode:** `{verdict['mode']}` | **Panel Size:** `{verdict['panel_size']}`"
        f" | **Status:** `{verdict['status']}`",
        f"- **Topic Key:** `{verdict['topic_key']}`"
        f" | **Category:** `{verdict['category']}`",
        f"- **Decision:** {_clean_text(verdict['decision'])}",
        f"- **Confidence:** `{verdict['confidence']:.2f}`"
        f" | **Spec DRAFT-Only Guard:** `{verdict['spec_draft_only_enforced']}`",
        "",
        "## 1. Dilemma & Candidate Options",
        "",
        _clean_text(dilemma["summary"]),
        "",
    ]
    for opt in dilemma["options"]:
        title = _clean_text(opt["title"])
        lines.append(f"- **`{opt['id']}` (`{opt['source_id']}`):** {title}")
    lines.extend(
        [
            "",
            "## 2. Deterministic IRV Tally",
            "",
            *_render_irv_lines(verdict["irv_rounds"]),
            "",
            *_render_ballot_lines(ballots),
            *_render_arbiter_lines(verdict),
        ]
    )
    needs_human = verdict["mode"] == "manual" or verdict["status"] in (
        "ESCALATE_TO_HUMAN",
        "FALLBACK_ASK_USER",
    )
    if needs_human:
        lines.append(
            "> **Human Action Required:** Awaiting explicit user confirmation before "
            "any code, spec promotion (`DRAFT -> APPROVED`), or file mutation."
        )
    return "\n".join(lines).rstrip() + "\n"


def cmd_render_acta(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Renderiza acta Markdown SEC-06 en .agents/artifacts/curia/<id>/acta.md."""
    workspace = _resolve_workspace(args.workspace)
    session_dir = _session_cache_dir(workspace, args.session_id)
    docket = _load_strict_json(workspace, str(session_dir / "docket.json"))
    _verify_docket_integrity(docket)
    verdict = _load_strict_json(workspace, str(session_dir / "verdict.json"))
    _verify_verdict_integrity(verdict)
    ballots_file = session_dir / "ballots.json"
    ballots = (
        list(_load_strict_json(workspace, str(ballots_file)).get("ballots", []))
        if ballots_file.is_file()
        else []
    )
    acta_path = _session_artifact_path(workspace, args.session_id, args.output)
    atomic_write_text(
        acta_path, _render_acta_markdown(docket, verdict, ballots), mode=0o644
    )
    return EXIT_OK, {
        "ok": True,
        "acta_path": str(acta_path),
        "status": verdict["status"],
    }


def _build_ledger_envelope(verdict: dict[str, Any]) -> dict[str, Any]:
    can_lock = (
        verdict["status"] == "DECIDED"
        and not verdict["spec_draft_only_enforced"]
        and verdict["category"] not in HUMAN_ONLY_CATEGORIES
        and verdict["category"] not in DRAFT_ONLY_CATEGORIES
    )
    resolver = "curia" if can_lock else "deferred_human"
    ledger_status = "LOCKED" if can_lock else "DEFERRED_HUMAN"
    chosen = verdict["chosen_source_option_id"] if can_lock else None
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "verdict",
        "payload": {
            "topic_key": verdict["topic_key"],
            "category": verdict["category"],
            "resolver": resolver,
            "status": ledger_status,
            "chosen_option_id": chosen,
            "decision": _clean_text(verdict["decision"], max_len=1000),
            "rationale": _clean_text(verdict["rationale"], max_len=2000),
            "confidence": float(verdict["confidence"]),
            "affected_files": list(verdict["affected_files"]),
            "override_poc": verdict.get("override_poc"),
        },
    }


def cmd_export_ledger(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Exporta veredicto curia-decision.v1.schema.json para convergence_loop_ctl."""
    workspace = _resolve_workspace(args.workspace)
    session_dir = _session_cache_dir(workspace, args.session_id)
    verdict = _load_strict_json(workspace, str(session_dir / "verdict.json"))
    _verify_verdict_integrity(verdict)
    if verdict["status"] == "TIE_BREAKER_REQUIRED":
        raise CuriaInputError(
            "UNRESOLVED_TIE", "No se puede exportar ledger con empate pendiente."
        )
    envelope = _build_ledger_envelope(verdict)
    out_path = (
        _resolve_contained_path(workspace, args.output)
        if args.output
        else (session_dir / "ledger-verdict.json")
    )
    atomic_write_json(out_path, envelope, mode=0o600)
    return EXIT_OK, {"ok": True, "ledger_path": str(out_path), "envelope": envelope}


def _add_common_args(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--workspace", default=".", help="Ruta raiz del repositorio.")
    sub.add_argument(
        "--session-id", required=True, help="Identificador seguro de sesion curia."
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="QA-11X Curia Deterministic Tally & Arbiter Engine"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_prep = sub.add_parser("prepare-docket")
    _add_common_args(p_prep)
    p_prep.add_argument("--input", required=True)
    p_prep.add_argument("--mode", default=None)
    p_prep.add_argument("--panel-size", type=int, default=None)
    p_prep.add_argument("--subagent-capable", default=None)
    p_prep.add_argument("--ledger", default=None)

    p_tally = sub.add_parser("tally")
    _add_common_args(p_tally)
    p_tally.add_argument("--ballots", required=True)
    p_tally.add_argument("--dilemma-id", default=None)
    p_tally.add_argument("--subagent-capable", default=None)
    p_tally.add_argument("--ledger", default=None)

    p_arb = sub.add_parser("record-arbiter")
    _add_common_args(p_arb)
    p_arb.add_argument("--arbiter-ballot", required=True)

    p_acta = sub.add_parser("render-acta")
    _add_common_args(p_acta)
    p_acta.add_argument("--output", default=None)

    p_exp = sub.add_parser("export-ledger")
    _add_common_args(p_exp)
    p_exp.add_argument("--output", default=None)
    return parser


_DISPATCH = {
    "prepare-docket": cmd_prepare_docket,
    "tally": cmd_tally,
    "record-arbiter": cmd_record_arbiter,
    "render-acta": cmd_render_acta,
    "export-ledger": cmd_export_ledger,
}


def main(argv: list[str] | None = None) -> int:
    """Punto de entrada CLI determinista."""
    args = _build_parser().parse_args(argv)
    try:
        rc, payload = _DISPATCH[args.command](args)
    except CuriaLockedConflictError as exc:
        rc, payload = (
            EXIT_LOCKED_CONFLICT,
            {"ok": False, "error": exc.code, "message": exc.message},
        )
    except CuriaInputError as exc:
        rc, payload = (
            EXIT_CLI_ERROR,
            {"ok": False, "error": exc.code, "message": exc.message},
        )
    print(json.dumps(payload, ensure_ascii=False))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
