#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""_api_parity_web_frameworks.py — Extractores Hito 39 (NestJS, Koa, Hono, Nitro)."""

from __future__ import annotations

import os
import re
from pathlib import Path

from _api_parity_frameworks import (
    RawRouteTuple,
    _iter_filtered_files,
    _normalize_fs_route_segment,
    _strip_js_comments_keep_lines,
    join_url_paths,
)

_NODE_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs")

_NEST_GLOBAL_PREFIX_RE = re.compile(r"\bsetGlobalPrefix\(\s*['\"`]([^'\"`]+)['\"`]")
_NEST_CTRL_RE = re.compile(r"@Controller\s*\(([^)]*)\)")
_NEST_VERSION_RE = re.compile(r"@Version\s*\(([^)]*)\)")
_NEST_METHOD_RE = re.compile(
    r"@(Get|Post|Put|Patch|Delete)\s*\(\s*(?:['\"`]([^'\"`]*)['\"`])?\s*\)"
)
_QUOTED_STR_RE = re.compile(r"['\"`]([^'\"`]*)['\"`]")
_OBJ_PATH_RE = re.compile(r"\bpath\s*:\s*['\"`]([^'\"`]*)['\"`]")
_OBJ_VERSION_RE = re.compile(r"\bversion\s*:\s*(\[[^\]]+\]|['\"`][^'\"`]+['\"`])")

_KOA_ROUTER_CTOR_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
    r"new\s+(?:Koa)?Router\s*\(\s*\{[^}]*\bprefix\s*:\s*['\"`]([^'\"`]+)['\"`]"
)
_KOA_PREFIX_CALL_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\.prefix\(\s*['\"`]([^'\"`]+)['\"`]\s*\)"
)
_HONO_BASEPATH_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
    r"([A-Za-z_$][\w$]*)\.basePath\(\s*['\"`]([^'\"`]+)['\"`]\s*\)"
)
_HONO_ROUTE_MOUNT_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\.route\(\s*['\"`]([^'\"`]+)['\"`]\s*,\s*"
    r"([A-Za-z_$][\w$]*)\s*\)"
)
_CHAIN_VERB_RE = re.compile(
    r"\.\s*(get|post|put|patch|delete)\(\s*['\"`]([^'\"`\r\n]+)['\"`]",
    re.IGNORECASE,
)
_RECEIVER_VERB_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|patch|delete)\(\s*"
    r"['\"`]([^'\"`\r\n]+)['\"`]",
    re.IGNORECASE,
)
_INLINE_BASEPATH_RE = re.compile(r"\.basePath\(\s*['\"`]([^'\"`]+)['\"`]\s*\)")
_INLINE_BASEPATH_RECV_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\.basePath\(")
_HONO_CREATE_ROUTE_VAR_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*createRoute\s*\(\s*\{"
)
_HONO_INLINE_OPENAPI_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\.openapi\s*\(")
_OBJ_METHOD_RE = re.compile(
    r"\bmethod\s*:\s*['\"`](get|post|put|patch|delete)['\"`]",
    re.IGNORECASE,
)
_NODE_IMPORT_RE = re.compile(
    r"^\s*import\s+(?:\{\s*)?([A-Za-z_$][\w$]*)(?:\s*\})?\s+from\s+"
    r"['\"]([^'\"]+)['\"]",
    re.MULTILINE,
)
_NITRO_HANDLER_RE = re.compile(r"\b(?:defineEventHandler|eventHandler)\s*\(")
_NITRO_SUFFIX_RE = re.compile(r"\.(get|post|put|patch|delete)$", re.IGNORECASE)
_KOA_HONO_TOKENS = (
    "new Router(",
    "new KoaRouter(",
    ".prefix(",
    ".basePath(",
    ".route(",
    ".openapi(",
)


def _line_no(text: str, pos: int) -> int:
    return text[:pos].count("\n") + 1


def _find_brace_end(text: str, open_idx: int) -> int:
    depth = 0
    for idx in range(open_idx, min(len(text), open_idx + 1200)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return idx
    return min(len(text), open_idx + 400)


def _parse_version_tokens(raw_val: str) -> list[str]:
    tokens = _QUOTED_STR_RE.findall(raw_val)
    return [f"/v{t.lstrip('vV')}" for t in tokens if t.strip()]


def _parse_nest_controller_obj(stripped: str) -> tuple[str, list[str]]:
    path_m = _OBJ_PATH_RE.search(stripped)
    ver_m = _OBJ_VERSION_RE.search(stripped)
    vers = _parse_version_tokens(ver_m.group(1)) if ver_m else [""]
    return (path_m.group(1) if path_m else ""), (vers or [""])


def _parse_nest_controller_arg(arg_body: str) -> tuple[str, list[str]]:
    stripped = arg_body.strip()
    if not stripped:
        return "", [""]
    if stripped.startswith("{"):
        return _parse_nest_controller_obj(stripped)
    str_m = _QUOTED_STR_RE.search(stripped)
    return (str_m.group(1) if str_m else ""), [""]


def _collect_nest_global_prefix(files: list[Path]) -> str:
    for fpath in files:
        cleaned = _strip_js_comments_keep_lines(
            fpath.read_text(encoding="utf-8", errors="ignore")
        )
        m = _NEST_GLOBAL_PREFIX_RE.search(cleaned)
        if m:
            return join_url_paths("/", m.group(1))
    return ""


def _scan_adjacent_nest_version(
    lines: list[str], start: int, step: int
) -> list[str]:
    idx = start + step
    while 0 <= idx < len(lines):
        stripped = lines[idx].strip()
        if not stripped or not stripped.startswith("@"):
            break
        vm = _NEST_VERSION_RE.search(stripped)
        if vm:
            return _parse_version_tokens(vm.group(1)) or [""]
        idx += step
    return []


def _parse_nest_method_version(lines: list[str], line_idx: int) -> list[str]:
    return _scan_adjacent_nest_version(
        lines, line_idx, -1
    ) or _scan_adjacent_nest_version(lines, line_idx, 1)


def _build_nest_method_routes(
    verb: str,
    sub: str,
    ctrl_path: str,
    vers: list[str],
    meta: tuple[str, str, int],
) -> list[RawRouteTuple]:
    global_pref, rel_file, line_num = meta
    out: list[RawRouteTuple] = []
    for ver in vers:
        base = join_url_paths(global_pref, ver)
        full_p = join_url_paths(join_url_paths(base, ctrl_path), sub)
        out.append((verb, full_p, rel_file, line_num, line_num))
    return out


def _extract_nest_file_routes(
    cleaned: str, rel_file: str, global_pref: str
) -> list[RawRouteTuple]:
    if "@Controller" not in cleaned:
        return []
    lines = cleaned.splitlines()
    ctrl_path = ""
    ctrl_vers = [""]
    routes: list[RawRouteTuple] = []
    for idx, line in enumerate(lines):
        cm = _NEST_CTRL_RE.search(line)
        if cm:
            ctrl_path, ctrl_vers = _parse_nest_controller_arg(cm.group(1))
            continue
        mm = _NEST_METHOD_RE.search(line)
        if not mm:
            continue
        vers = _parse_nest_method_version(lines, idx) or ctrl_vers
        routes.extend(
            _build_nest_method_routes(
                mm.group(1).upper(),
                mm.group(2) or "",
                ctrl_path,
                vers,
                (global_pref, rel_file, idx + 1),
            )
        )
    return routes


def extract_nestjs_routes_from_scope(
    scope_dirs: list[Path], repo_root: Path
) -> list[RawRouteTuple]:
    files = list(_iter_filtered_files(scope_dirs, _NODE_EXTS))
    if not files:
        return []
    global_pref = _collect_nest_global_prefix(files)
    routes: list[RawRouteTuple] = []
    for fpath in files:
        cleaned = _strip_js_comments_keep_lines(
            fpath.read_text(encoding="utf-8", errors="ignore")
        )
        rel_file = fpath.relative_to(repo_root).as_posix()
        routes.extend(_extract_nest_file_routes(cleaned, rel_file, global_pref))
    return routes


def _resolve_node_import_file(
    importer: Path, spec: str, known: dict[Path, str]
) -> str | None:
    if not spec.startswith("."):
        return None
    base = re.sub(r"\.[cm]?[jt]s$", "", spec)
    for ext in (".ts", ".js", ".mts", ".mjs", "/index.ts", "/index.js"):
        cand = (importer.parent / f"{base}{ext}").resolve()
        if cand in known:
            return known[cand]
    return None


def _collect_local_router_prefixes(cleaned: str) -> dict[str, str]:
    prefs: dict[str, str] = {}
    for m in _KOA_ROUTER_CTOR_RE.finditer(cleaned):
        prefs[m.group(1)] = join_url_paths("/", m.group(2))
    for m in _KOA_PREFIX_CALL_RE.finditer(cleaned):
        prefs[m.group(1)] = join_url_paths("/", m.group(2))
    for m in _HONO_BASEPATH_RE.finditer(cleaned):
        parent_p = prefs.get(m.group(2), "")
        prefs[m.group(1)] = join_url_paths(parent_p, m.group(3))
    return prefs


def _collect_create_route_defs(cleaned: str) -> dict[str, tuple[str, str]]:
    defs: dict[str, tuple[str, str]] = {}
    for m in _HONO_CREATE_ROUTE_VAR_RE.finditer(cleaned):
        open_idx = cleaned.find("{", m.start())
        body = cleaned[open_idx : _find_brace_end(cleaned, open_idx) + 1]
        mm = _OBJ_METHOD_RE.search(body)
        pm = _OBJ_PATH_RE.search(body)
        if mm and pm:
            defs[m.group(1)] = (mm.group(1).upper(), pm.group(1))
    return defs


def _parse_inline_create_route(tail: str) -> tuple[str, str] | None:
    open_b = tail.find("{")
    if open_b < 0:
        return None
    end_b = _find_brace_end(tail, open_b) + 1
    body = tail[open_b:end_b]
    mm = _OBJ_METHOD_RE.search(body)
    pm = _OBJ_PATH_RE.search(body)
    if mm and pm:
        return mm.group(1).upper(), pm.group(1)
    return None


def _resolve_openapi_call(
    tail: str, route_defs: dict[str, tuple[str, str]]
) -> tuple[str, str] | None:
    if tail.lstrip().startswith("createRoute"):
        return _parse_inline_create_route(tail)
    id_m = re.match(r"\s*([A-Za-z_$][\w$]*)", tail)
    if id_m and id_m.group(1) in route_defs:
        return route_defs[id_m.group(1)]
    return None


def _extract_openapi_calls(
    cleaned: str,
    rel_file: str,
    prefs: dict[str, str],
    route_defs: dict[str, tuple[str, str]],
) -> list[RawRouteTuple]:
    routes: list[RawRouteTuple] = []
    for m in _HONO_INLINE_OPENAPI_RE.finditer(cleaned):
        pref = prefs.get(m.group(1), "")
        tail = cleaned[m.end() : m.end() + 400]
        resolved = _resolve_openapi_call(tail, route_defs)
        if resolved is None:
            continue
        verb, sub = resolved
        ln = _line_no(cleaned, m.start())
        routes.append((verb, join_url_paths(pref, sub), rel_file, ln, ln))
    return routes


def _resolve_line_receiver_prefix(
    recv: str, line: str, prefs: dict[str, str], outer_pref: str
) -> str:
    fallback = "" if recv in ("app", "server") else outer_pref
    pref = prefs.get(recv) or fallback
    bp_m = _INLINE_BASEPATH_RE.search(line)
    if bp_m:
        return join_url_paths(pref, bp_m.group(1))
    return pref


def _extract_line_chained_routes(
    line: str, pref: str, rel_file: str, line_idx: int
) -> list[RawRouteTuple]:
    routes: list[RawRouteTuple] = []
    for vm in _CHAIN_VERB_RE.finditer(line):
        sub = vm.group(2).strip()
        if not sub.startswith("/"):
            continue
        full_p = join_url_paths(pref, sub)
        routes.append((vm.group(1).upper(), full_p, rel_file, line_idx, line_idx))
    return routes


def _extract_chained_and_prefixed_routes(
    cleaned: str, rel_file: str, prefs: dict[str, str], outer_pref: str
) -> list[RawRouteTuple]:
    routes: list[RawRouteTuple] = []
    for line_idx, line in enumerate(cleaned.splitlines(), start=1):
        first = _RECEIVER_VERB_RE.search(line) or _INLINE_BASEPATH_RECV_RE.search(line)
        if not first:
            continue
        pref = _resolve_line_receiver_prefix(first.group(1), line, prefs, outer_pref)
        routes.extend(_extract_line_chained_routes(line, pref, rel_file, line_idx))
    return routes


def _collect_file_imports(
    fpath: Path, cleaned: str, known: dict[Path, str]
) -> dict[str, str]:
    imports: dict[str, str] = {}
    for im in _NODE_IMPORT_RE.finditer(cleaned):
        resolved = _resolve_node_import_file(fpath, im.group(2), known)
        if resolved:
            imports[im.group(1)] = resolved
    return imports


def _collect_hono_mounts(
    files: list[Path],
    texts: dict[str, str],
    known: dict[Path, str],
) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
    file_mounts: dict[str, str] = {}
    local_mounts: dict[str, dict[str, str]] = {}
    for fpath in files:
        rel = known[fpath.resolve()]
        cleaned = texts[rel]
        imports = _collect_file_imports(fpath, cleaned, known)
        for mm in _HONO_ROUTE_MOUNT_RE.finditer(cleaned):
            mount_pref, target = join_url_paths("/", mm.group(2)), mm.group(3)
            if target in imports:
                file_mounts[imports[target]] = mount_pref
            else:
                local_mounts.setdefault(rel, {})[target] = mount_pref
    return file_mounts, local_mounts


def _is_koa_or_hono_file(cleaned: str, rel: str, file_mounts: dict[str, str]) -> bool:
    return rel in file_mounts or any(tok in cleaned for tok in _KOA_HONO_TOKENS)


def extract_koa_hono_routes_from_scope(
    scope_dirs: list[Path], repo_root: Path
) -> list[RawRouteTuple]:
    files = list(_iter_filtered_files(scope_dirs, _NODE_EXTS))
    if not files:
        return []
    known = {f.resolve(): f.relative_to(repo_root).as_posix() for f in files}
    texts = {
        known[f.resolve()]: _strip_js_comments_keep_lines(
            f.read_text(encoding="utf-8", errors="ignore")
        )
        for f in files
    }
    file_mounts, local_mounts = _collect_hono_mounts(files, texts, known)
    routes: list[RawRouteTuple] = []
    for fpath in files:
        rel = known[fpath.resolve()]
        cleaned = texts[rel]
        if not _is_koa_or_hono_file(cleaned, rel, file_mounts):
            continue
        prefs = _collect_local_router_prefixes(cleaned)
        for sym, mpref in local_mounts.get(rel, {}).items():
            prefs[sym] = join_url_paths(mpref, prefs.get(sym, ""))
        outer = file_mounts.get(rel, "")
        route_defs = _collect_create_route_defs(cleaned)
        routes.extend(_extract_openapi_calls(cleaned, rel, prefs, route_defs))
        routes.extend(_extract_chained_and_prefixed_routes(cleaned, rel, prefs, outer))
    return routes


def _collect_nitro_segments(rel_parts: tuple[str, ...], clean_stem: str) -> list[str]:
    raw_segs = list(rel_parts[:-1])
    if clean_stem and clean_stem != "index":
        raw_segs.append(clean_stem)
    out: list[str] = []
    for seg in raw_segs:
        norm = _normalize_fs_route_segment(seg)
        if norm is not None:
            out.append(norm)
    return out


def _parse_nitro_file_route(
    rel_parts: tuple[str, ...], base_prefix: str
) -> tuple[str, str]:
    stem, _ = os.path.splitext(rel_parts[-1])
    suffix_m = _NITRO_SUFFIX_RE.search(stem)
    verb = suffix_m.group(1).upper() if suffix_m else "*"
    clean_stem = stem[: suffix_m.start()] if suffix_m else stem
    norm_segs = _collect_nitro_segments(rel_parts, clean_stem)
    sub_path = "/" + "/".join(norm_segs) if norm_segs else "/"
    return verb, join_url_paths(base_prefix, sub_path)


def _extract_nitro_mount_dir(
    base_dir: Path, base_pref: str, repo_root: Path
) -> list[RawRouteTuple]:
    if not base_dir.is_dir():
        return []
    routes: list[RawRouteTuple] = []
    for fpath in _iter_filtered_files([base_dir], _NODE_EXTS):
        cleaned = _strip_js_comments_keep_lines(
            fpath.read_text(encoding="utf-8", errors="ignore")
        )
        m = _NITRO_HANDLER_RE.search(cleaned)
        if not m:
            continue
        verb, url_path = _parse_nitro_file_route(
            fpath.relative_to(base_dir).parts, base_pref
        )
        ln = _line_no(cleaned, m.start())
        rel_file = fpath.relative_to(repo_root).as_posix()
        routes.append((verb, url_path, rel_file, ln, ln))
    return routes


def extract_nuxt_nitro_routes_from_scope(
    scope_dir: Path, repo_root: Path
) -> list[RawRouteTuple]:
    mounts = (
        (scope_dir / "server" / "api", "/api"),
        (scope_dir / "server" / "routes", ""),
    )
    routes: list[RawRouteTuple] = []
    for base_dir, base_pref in mounts:
        routes.extend(_extract_nitro_mount_dir(base_dir, base_pref, repo_root))
    return routes
