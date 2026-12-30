"""Strict Pydantic schemas for Hito 6 observability, maintenance, and alert webhooks."""

from __future__ import annotations

from typing import Any, Literal
from uuid import UUID

from pydantic import Field, field_validator

from app.schemas.common import StrictBaseModel, normalize_single_line

AlertEventType = Literal[
    "cve.critical_exposed",
    "hardening.score_drop",
    "patch_plan.pending_approval",
    "patch_plan.rolled_back",
    "ops.test",
]


class AlertWebhookCreateRequest(StrictBaseModel):
    """Request payload to register an HMAC-SHA256 signed outbound webhook."""

    name: str = Field(min_length=3, max_length=128)
    target_url: str = Field(min_length=8, max_length=512)
    secret: str = Field(min_length=16, max_length=256)
    events: list[AlertEventType] = Field(min_length=1, max_length=10)
    is_active: bool = True

    @field_validator("name", "target_url", "secret", mode="before")
    @classmethod
    def _clean_fields(cls, value: Any) -> Any:
        return normalize_single_line(value)

    @field_validator("events")
    @classmethod
    def _dedupe_events(cls, values: list[AlertEventType]) -> list[AlertEventType]:
        return list(dict.fromkeys(values))


class AlertWebhookUpdateRequest(StrictBaseModel):
    """Partial update payload for an outbound alert webhook subscription."""

    name: str | None = Field(default=None, min_length=3, max_length=128)
    target_url: str | None = Field(default=None, min_length=8, max_length=512)
    secret: str | None = Field(default=None, min_length=16, max_length=256)
    events: list[AlertEventType] | None = Field(default=None, min_length=1, max_length=10)
    is_active: bool | None = None

    @field_validator("name", "target_url", "secret", mode="before")
    @classmethod
    def _clean_optional_fields(cls, value: Any) -> Any:
        return normalize_single_line(value)

    @field_validator("events")
    @classmethod
    def _dedupe_optional_events(
        cls, values: list[AlertEventType] | None
    ) -> list[AlertEventType] | None:
        return list(dict.fromkeys(values)) if values is not None else None


class AlertWebhookResponse(StrictBaseModel):
    """Metadata view for a registered webhook (never exposes plaintext secret)."""

    id: UUID
    name: str
    target_url: str
    events: list[str]
    is_active: bool
    vault_kid: str
    created_at: str
    updated_at: str


class AlertDeliveryResponse(StrictBaseModel):
    """Receipt record for an outbound signed webhook delivery attempt."""

    id: UUID
    webhook_id: UUID
    event_type: str
    payload_sha256: str
    status: str
    http_status: int | None
    error_detail: str | None
    delivered_at: str


class MaintenancePruneResponse(StrictBaseModel):
    """Summary of expired auth and retention artifacts purged by admin maintenance."""

    pruned_revoked_tokens: int
    pruned_mfa_challenges: int
    pruned_snapshots: int = 0
    pruned_alert_deliveries: int = 0
    pruned_idempotency_records: int = 0
    pruned_background_jobs: int = 0
    pruned_webhook_outbox: int = 0
    dry_run: bool = False
    executed_at: str


class BackgroundJobResponse(StrictBaseModel):
    """Status snapshot for a PostgreSQL-backed asynchronous Control Plane job."""

    id: UUID
    job_type: str
    status: str
    progress_current: int
    progress_total: int
    attempts: int
    max_attempts: int
    result: dict[str, object] | None = None
    error_detail: str | None = None
    created_at: str
    updated_at: str
    finished_at: str | None = None
