"""Offline End-of-Life (EOL) catalog API schemas."""

from __future__ import annotations

from datetime import date
from typing import Literal
from uuid import UUID

from pydantic import Field, field_validator

from app.schemas.common import StrictBaseModel, sanitize_single_line

EolOsFamily = Literal["debian", "ubuntu", "rhel", "centos", "alpine", "suse", "other"]


class EolCatalogEntryIn(StrictBaseModel):
    """Single Linux distribution lifecycle record for offline EOL catalog import."""

    os_family: EolOsFamily
    os_version: str = Field(min_length=1, max_length=64)
    codename: str | None = Field(default=None, max_length=64)
    release_date: date | None = None
    standard_eol_date: date
    extended_eol_date: date | None = None
    notes: str | None = Field(default=None, max_length=500)

    @field_validator("os_version")
    @classmethod
    def _clean_version(cls, value: str) -> str:
        return sanitize_single_line(value).strip()

    @field_validator("codename", "notes")
    @classmethod
    def _clean_optional_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = sanitize_single_line(value).strip()
        return cleaned or None


class EolCatalogItemResponse(StrictBaseModel):
    """Serialized EOL catalog entry with live support classification."""

    id: UUID
    os_family: str
    os_version: str
    codename: str | None
    release_date: str | None
    standard_eol_date: str
    extended_eol_date: str | None
    notes: str | None
    computed_status: Literal["supported", "approaching_eol", "eol"]


class EolCatalogImportRequest(StrictBaseModel):
    """Offline batch upsert payload for Linux EOL dates (admin)."""

    entries: list[EolCatalogEntryIn] = Field(min_length=1, max_length=500)
    reevaluate_fleet: bool = True


class EolCatalogImportResponse(StrictBaseModel):
    """Outcome summary for offline EOL catalog import and optional fleet re-evaluation."""

    upserted: int
    hosts_reevaluated: int = 0
    eol_hosts_count: int = 0
    approaching_eol_count: int = 0


class EolFleetReevaluateResponse(StrictBaseModel):
    """Summary of offline EOL re-evaluation across all monitored hosts."""

    hosts_reevaluated: int
    eol_hosts_count: int
    approaching_eol_count: int
