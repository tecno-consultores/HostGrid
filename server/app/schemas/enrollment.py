"""Agent enrollment and heartbeat schemas."""

from __future__ import annotations

from typing import Any, Literal
from uuid import UUID

from pydantic import Field, field_validator

from app.schemas.common import (
    StrictBaseModel,
    normalize_optional_blank_to_none,
    normalize_single_line,
)

EnvironmentType = Literal["prod", "staging", "dev", "dmz"]
ConnectivityMode = Literal["lan", "relay", "airgapped", "agentless"]
OsFamilyType = Literal["debian", "ubuntu", "rhel", "centos", "alpine", "suse", "other"]
ArchType = Literal["amd64", "arm64", "386"]
InitSystemType = Literal["systemd", "sysvinit", "upstart", "openrc", "unknown"]


class EnrollmentTokenCreateRequest(StrictBaseModel):
    """Operator request to generate a single-use enrollment token."""

    label: str = Field(min_length=1, max_length=128)
    environment: EnvironmentType = "prod"
    ttl_minutes: int = Field(default=60, ge=5, le=10080)

    @field_validator("label", mode="before")
    @classmethod
    def _clean_label(cls, value: Any) -> Any:
        return normalize_single_line(value)


class EnrollmentTokenResponse(StrictBaseModel):
    """Issued single-use enrollment token (plaintext returned only once)."""

    id: UUID
    enrollment_token: str
    label: str
    environment: EnvironmentType
    expires_at: str


class EnrollmentTokenListItem(StrictBaseModel):
    """Metadata view for an enrollment token (never exposes plaintext or hash)."""

    id: UUID
    label: str
    environment: EnvironmentType
    created_by: UUID
    expires_at: str
    used_at: str | None
    used_by_host_id: UUID | None
    status: Literal["active", "used", "expired"]
    created_at: str


class EnrollmentRegisterRequest(StrictBaseModel):
    """Agent registration payload using a single-use enrollment token."""

    enrollment_token: str = Field(min_length=16, max_length=128)
    hostname: str = Field(min_length=1, max_length=255)
    machine_id_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    os_family: OsFamilyType = "other"
    os_name: str = Field(min_length=1, max_length=128)
    os_version: str = Field(min_length=1, max_length=64)
    kernel_version: str = Field(min_length=1, max_length=128)
    arch: ArchType = "amd64"
    init_system: InitSystemType = "unknown"
    connectivity_mode: ConnectivityMode = "lan"
    environment: EnvironmentType | None = None

    @field_validator(
        "enrollment_token",
        "hostname",
        "machine_id_hash",
        "os_name",
        "os_version",
        "kernel_version",
        mode="before",
    )
    @classmethod
    def _clean_text(cls, value: Any) -> Any:
        return normalize_single_line(value)


class EnrollmentRegisterResponse(StrictBaseModel):
    """Agent identity and signing public key returned on successful registration."""

    host_id: UUID
    agent_credential: str
    bundle_signing_pubkey_b64: str
    heartbeat_interval_sec: int = 300
    scan_interval_sec: int = 3600


class HeartbeatRequest(StrictBaseModel):
    """Periodic agent heartbeat payload."""

    agent_version: str = Field(min_length=1, max_length=32)
    lynis_version: str | None = Field(default=None, max_length=32)
    uptime_sec: int = Field(default=0, ge=0)
    last_scan_at: str | None = Field(default=None, max_length=64)
    repo_access_ok: bool | None = None

    @field_validator("agent_version", mode="before")
    @classmethod
    def _clean_agent_version(cls, value: Any) -> Any:
        return normalize_single_line(value)

    @field_validator("lynis_version", "last_scan_at", mode="before")
    @classmethod
    def _clean_optional_fields(cls, value: Any) -> Any:
        return normalize_optional_blank_to_none(value)


class HeartbeatResponse(StrictBaseModel):
    """Heartbeat acknowledgment."""

    host_id: UUID
    status: Literal["ok"] = "ok"
    server_time: str


class AgentRotateCredentialResponse(StrictBaseModel):
    """Newly issued agent credential after self-rotation."""

    host_id: UUID
    agent_credential: str
    rotated_at: str


class HostCredentialRevokeRequest(StrictBaseModel):
    """Operator/admin rationale for revoking a host's active agent credential."""

    rationale: str = Field(default="Revoked by operator", min_length=3, max_length=500)

    @field_validator("rationale", mode="before")
    @classmethod
    def _clean_rationale(cls, value: Any) -> Any:
        return normalize_single_line(value)


class HostCredentialRevokeResponse(StrictBaseModel):
    """Confirmation that an enrolled host's agent credential has been revoked."""

    host_id: UUID
    hostname: str
    credential_revoked: Literal[True] = True
    revoked_at: str
