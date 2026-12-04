"""Strict Pydantic schemas for HostGrid MCP JSON-RPC 2.0 server and tools."""

from __future__ import annotations

from typing import Any, Literal
from uuid import UUID

from pydantic import Field, field_validator

from app.schemas.common import StrictBaseModel, sanitize_single_line
from app.schemas.patching import PatchPlanCreateRequest


class McpJsonRpcRequest(StrictBaseModel):
    """Inbound MCP JSON-RPC 2.0 message."""

    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int | None = None
    method: str = Field(min_length=1, max_length=128)
    params: dict[str, Any] = Field(default_factory=dict)

    @field_validator("method")
    @classmethod
    def _clean_method(cls, value: str) -> str:
        return sanitize_single_line(value).strip()


class McpToolCallParams(StrictBaseModel):
    """Parameters for MCP tools/call invocation."""

    name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        return sanitize_single_line(value).strip()


class EmptyArgs(StrictBaseModel):
    """Empty arguments object for zero-parameter MCP tools."""


class ListHostsArgs(StrictBaseModel):
    """Arguments for list_hosts MCP tool."""

    search: str | None = Field(default=None, max_length=128)
    os_family: str | None = Field(default=None, max_length=32)
    eol_status: str | None = Field(default=None, max_length=32)
    connectivity_mode: str | None = Field(default=None, max_length=32)
    repo_access_ok: bool | None = None
    limit: int = Field(default=50, ge=1, le=100)
    offset: int = Field(default=0, ge=0)


class HostIdArgs(StrictBaseModel):
    """Arguments targeting a single host UUID."""

    host_id: UUID


class SnapshotIdArgs(StrictBaseModel):
    """Arguments targeting a single snapshot UUID."""

    snapshot_id: UUID


class SnapshotFindingsArgs(StrictBaseModel):
    """Arguments for list_snapshot_findings MCP tool."""

    snapshot_id: UUID
    severity: str | None = Field(default=None, max_length=16)
    category: str | None = Field(default=None, max_length=32)
    limit: int = Field(default=50, ge=1, le=100)
    offset: int = Field(default=0, ge=0)


class SearchCvesArgs(StrictBaseModel):
    """Arguments for search_cves MCP tool."""

    query: str = Field(min_length=1, max_length=128)

    @field_validator("query")
    @classmethod
    def _clean_query(cls, value: str) -> str:
        return sanitize_single_line(value).strip()


class ExportReportArgs(StrictBaseModel):
    """Arguments for export_host_report MCP tool."""

    host_id: UUID
    report_format: Literal["json", "sarif", "markdown", "html"] = "json"


class ListEolArgs(StrictBaseModel):
    """Arguments for list_eol_catalog MCP tool."""

    os_family: str | None = Field(default=None, max_length=32)
    limit: int = Field(default=50, ge=1, le=100)
    offset: int = Field(default=0, ge=0)


class ListPatchPlansArgs(StrictBaseModel):
    """Arguments for list_patch_plans MCP tool."""

    status: str | None = Field(default=None, max_length=32)
    limit: int = Field(default=50, ge=1, le=100)
    offset: int = Field(default=0, ge=0)


class ProposePatchPlanArgs(PatchPlanCreateRequest):
    """Arguments for propose_patch_plan (creates DRAFT/DRY_RUN_READY plan, no auto-apply)."""

    idempotency_key: UUID | None = None
