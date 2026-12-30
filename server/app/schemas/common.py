"""Base Pydantic schemas, NFKC normalization, and pagination envelopes."""

from __future__ import annotations

import json
import re
import unicodedata
from contextlib import suppress
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.core.errors import DomainError

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_MULTILINE_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_single_line(value: str) -> str:
    """Apply Unicode NFKC normalization and reject ASCII control characters."""
    normalized = unicodedata.normalize("NFKC", value)
    if _CONTROL_CHAR_RE.search(normalized):
        raise ValueError("Control characters are not allowed in single-line strings.")
    return normalized


def sanitize_multiline(value: str) -> str:
    """Apply Unicode NFKC normalization allowing CR/LF/TAB in multiline payloads."""
    normalized = unicodedata.normalize("NFKC", value)
    if _MULTILINE_CTRL_RE.search(normalized):
        raise ValueError("Disallowed control characters in multiline payload.")
    return normalized


def normalize_single_line(value: Any) -> Any:
    """Pre-validation NFKC + control-char + strip normalizer for single-line strings."""
    if not isinstance(value, str):
        return value
    return sanitize_single_line(value).strip()


def normalize_optional_blank_to_none(value: Any) -> Any:
    """Pre-validation NFKC + control-char + strip normalizer collapsing blank strings to None."""
    if not isinstance(value, str):
        return value
    cleaned = sanitize_single_line(value).strip()
    return cleaned or None


def normalize_multiline(value: Any) -> Any:
    """Pre-validation NFKC + multiline control-char normalizer (allows CR/LF/TAB)."""
    if not isinstance(value, str):
        return value
    return sanitize_multiline(value)


def normalize_string_list(value: Any) -> Any:
    """Pre-validation NFKC + control-char + strip normalizer for lists of strings."""
    if not isinstance(value, list):
        return value
    return [normalize_single_line(item) for item in value]


def normalize_string_dict(value: Any) -> Any:
    """Pre-validation NFKC + control-char + strip normalizer for string-to-string mappings."""
    if not isinstance(value, dict):
        return value
    return {
        normalize_single_line(raw_k): normalize_single_line(raw_v)
        for raw_k, raw_v in value.items()
    }


def _push_dict_entries(node: dict[Any, Any], stack: list[Any]) -> None:
    for key, val in node.items():
        if isinstance(key, str):
            sanitize_single_line(key)
        stack.append(val)


def validate_nested_strings(root: Any) -> None:
    """Iteratively validate all dict keys and string leaves against disallowed controls."""
    stack: list[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            sanitize_multiline(node)
        elif isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            _push_dict_entries(node, stack)


def normalize_cve_feed_payload(value: Any) -> Any:
    """Validate raw CVE feed payload text and decoded JSON keys/string leaves."""
    if not isinstance(value, str):
        return value
    cleaned = sanitize_multiline(value).strip()
    if cleaned.startswith(("{", "[")):
        with suppress(json.JSONDecodeError):
            validate_nested_strings(json.loads(cleaned))
    return cleaned


def sanitize_query_optional(value: str | None) -> str | None:
    """Normalize optional HTTP query parameter and reject control characters with HTTP 422."""
    if value is None:
        return None
    try:
        cleaned = sanitize_single_line(value).strip()
    except ValueError as exc:
        raise DomainError(
            status_code=422,
            title="Unprocessable Entity",
            detail=str(exc),
            error_type="urn:hostgrid:error:validation",
        ) from exc
    return cleaned or None


def sanitize_query_required(value: str) -> str:
    """Normalize HTTP query string parameter and reject control characters with HTTP 422."""
    try:
        return sanitize_single_line(value).strip()
    except ValueError as exc:
        raise DomainError(
            status_code=422,
            title="Unprocessable Entity",
            detail=str(exc),
            error_type="urn:hostgrid:error:validation",
        ) from exc


class StrictBaseModel(BaseModel):
    """Base DTO enforcing extra='forbid' and strict field validation."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)


class PaginatedResponse[T](StrictBaseModel):
    """Standard bounded pagination envelope."""

    items: list[T]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0)
