"""Snapshot ingestion, agentless payload, and air-gapped bundle schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, field_validator

from app.schemas.common import (
    StrictBaseModel,
    normalize_multiline,
    normalize_optional_blank_to_none,
    normalize_single_line,
    normalize_string_dict,
    normalize_string_list,
)
from app.schemas.enrollment import (
    ArchType,
    ConnectivityMode,
    EnvironmentType,
    InitSystemType,
    OsFamilyType,
)


class CapabilityItem(StrictBaseModel):
    """Single Capability Probe feature status."""

    status: Literal["supported", "not_supported_on_os", "error"]
    binary: str | None = Field(default=None, max_length=128)
    reason: str | None = Field(default=None, max_length=255)
    fallback_used: bool = False

    @field_validator("binary", "reason", mode="before")
    @classmethod
    def _clean_optional(cls, value: Any) -> Any:
        return normalize_single_line(value)


class ProbePayload(StrictBaseModel):
    """Host operating system, init, and capability detection output."""

    os_family: OsFamilyType = "other"
    os_name: str = Field(min_length=1, max_length=128)
    os_version: str = Field(min_length=1, max_length=64)
    kernel_version: str = Field(min_length=1, max_length=128)
    arch: ArchType = "amd64"
    init_system: InitSystemType = "unknown"
    capabilities: dict[str, CapabilityItem] = Field(default_factory=dict)

    @field_validator("os_name", "os_version", "kernel_version", mode="before")
    @classmethod
    def _clean_probe_text(cls, value: Any) -> Any:
        return normalize_single_line(value)


class PackageItem(StrictBaseModel):
    """Single installed software package from dpkg, rpm, apk, pkg (BSD), or pkginfo (Solaris)."""

    package_manager: Literal["dpkg", "rpm", "apk", "pkg", "pkginfo"]
    name: str = Field(min_length=1, max_length=255)
    source_package: str | None = Field(default=None, max_length=255)
    epoch: str = Field(default="", max_length=16)
    version: str = Field(min_length=1, max_length=128)
    release: str = Field(default="", max_length=128)
    arch: str = Field(default="unknown", max_length=32)

    @field_validator("name", "version", "arch", "epoch", "release", mode="before")
    @classmethod
    def _clean_required(cls, value: Any) -> Any:
        return normalize_single_line(value)

    @field_validator("source_package", mode="before")
    @classmethod
    def _clean_source_package(cls, value: Any) -> Any:
        return normalize_optional_blank_to_none(value)


class ListeningSocket(StrictBaseModel):
    """Active listening socket detected on the host."""

    proto: Literal["tcp", "tcp6", "udp", "udp6"] = "tcp"
    local_addr: str = Field(min_length=1, max_length=64)
    port: int = Field(ge=0, le=65535)
    process: str = Field(default="", max_length=128)
    pid: int | None = Field(default=None, ge=0)

    @field_validator("local_addr", "process", mode="before")
    @classmethod
    def _clean_socket_text(cls, value: Any) -> Any:
        return normalize_single_line(value)


class NetworkPayload(StrictBaseModel):
    """Host network collector output."""

    listening_sockets: list[ListeningSocket] = Field(default_factory=list)


class ServiceItem(StrictBaseModel):
    """Running or configured service detected by init collector."""

    name: str = Field(min_length=1, max_length=128)
    state: str = Field(min_length=1, max_length=32)
    init_system: str = Field(default="unknown", max_length=32)

    @field_validator("name", "state", "init_system", mode="before")
    @classmethod
    def _clean_service(cls, value: Any) -> Any:
        return normalize_single_line(value)


class ReposPayload(StrictBaseModel):
    """Repository reachability, GPG trust, and configured sources."""

    access_ok: bool | None = None
    gpg_verified: bool | None = None
    configured_sources: list[str] = Field(default_factory=list)
    check_detail: str = Field(default="", max_length=255)

    @field_validator("check_detail", mode="before")
    @classmethod
    def _clean_detail(cls, value: Any) -> Any:
        return normalize_single_line(value)

    @field_validator("configured_sources", mode="before")
    @classmethod
    def _clean_sources(cls, value: Any) -> Any:
        return normalize_string_list(value)


class LynisPayload(StrictBaseModel):
    """Portable Lynis execution result and raw report data."""

    executed: bool = False
    lynis_version: str | None = Field(default=None, max_length=32)
    report_dat: str = Field(default="")

    @field_validator("lynis_version", mode="before")
    @classmethod
    def _clean_lynis_version(cls, value: Any) -> Any:
        return normalize_optional_blank_to_none(value)

    @field_validator("report_dat", mode="before")
    @classmethod
    def _clean_report(cls, value: Any) -> Any:
        return normalize_multiline(value)


class SnapshotIngestRequest(StrictBaseModel):
    """Snapshot payload submitted by enrolled agent or inside .bundle."""

    host_id: UUID | None = None
    hostname: str | None = Field(default=None, max_length=255)
    machine_id_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    environment: EnvironmentType | None = None
    collected_at: datetime
    agent_version: str = Field(min_length=1, max_length=32)
    connectivity_mode: ConnectivityMode = "lan"
    probe: ProbePayload
    packages: list[PackageItem] = Field(default_factory=list)
    network: NetworkPayload = Field(default_factory=NetworkPayload)
    services: list[ServiceItem] = Field(default_factory=list)
    sysctl: dict[str, str] = Field(default_factory=dict)
    repos: ReposPayload = Field(default_factory=ReposPayload)
    lynis: LynisPayload = Field(default_factory=LynisPayload)

    @field_validator("hostname", mode="before")
    @classmethod
    def _clean_hostname(cls, value: Any) -> Any:
        return normalize_optional_blank_to_none(value)

    @field_validator("machine_id_hash", "agent_version", mode="before")
    @classmethod
    def _clean_version(cls, value: Any) -> Any:
        return normalize_single_line(value)

    @field_validator("sysctl", mode="before")
    @classmethod
    def _clean_sysctl(cls, value: Any) -> Any:
        return normalize_string_dict(value)


class AgentlessIngestRequest(StrictBaseModel):
    """Snapshot payload generated by agentless/collect_posix.sh."""

    hostname: str = Field(min_length=1, max_length=255)
    machine_id_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    environment: EnvironmentType | None = None
    collected_at: datetime
    agent_version: str = Field(default="agentless-posix-1.0", min_length=1, max_length=32)
    connectivity_mode: Literal["agentless"] = "agentless"
    probe: ProbePayload
    packages: list[PackageItem] = Field(default_factory=list)
    network: NetworkPayload = Field(default_factory=NetworkPayload)
    services: list[ServiceItem] = Field(default_factory=list)
    sysctl: dict[str, str] = Field(default_factory=dict)
    repos: ReposPayload = Field(default_factory=ReposPayload)
    lynis: LynisPayload = Field(default_factory=LynisPayload)

    @field_validator("hostname", "machine_id_hash", "agent_version", mode="before")
    @classmethod
    def _clean_agentless_text(cls, value: Any) -> Any:
        return normalize_single_line(value)

    @field_validator("sysctl", mode="before")
    @classmethod
    def _clean_sysctl(cls, value: Any) -> Any:
        return normalize_string_dict(value)


class BundleManifestFile(StrictBaseModel):
    """Single file integrity entry inside air-gapped .bundle manifest."""

    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=0)


class BundleManifest(StrictBaseModel):
    """Strict schema for manifest.json inside an air-gapped .bundle archive."""

    bundle_format_version: Literal["1.0"]
    bundle_id: UUID
    created_at: datetime
    hostname: str = Field(min_length=1, max_length=255)
    machine_id_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    agent_version: str = Field(min_length=1, max_length=32)
    signature_mode: Literal["ed25519", "hmac_host", "sha256_integrity_only"]
    files: dict[str, BundleManifestFile]

    @field_validator("hostname", "machine_id_hash", "agent_version", mode="before")
    @classmethod
    def _clean_manifest_text(cls, value: Any) -> Any:
        return normalize_single_line(value)


class SnapshotCreatedResponse(StrictBaseModel):
    """Summary returned when a snapshot is ingested."""

    snapshot_id: UUID
    host_id: UUID
    previous_snapshot_id: UUID | None
    ingestion_source: str
    hardening_index: int | None
    eol_status: str
    findings_total: int
    critical_cves_count: int
    high_cves_count: int
    drift_summary: dict[str, int]
    bundle_sha256: str | None = None


class SnapshotSummaryResponse(StrictBaseModel):
    """Historical snapshot entry for host timeline charts."""

    id: UUID
    host_id: UUID
    previous_snapshot_id: UUID | None
    ingestion_source: str
    agent_version: str
    collected_at: str
    ingested_at: str
    hardening_index: int | None
    lynis_version: str | None
    tests_executed: int
    tests_skipped: int
    warnings_count: int
    suggestions_count: int
    critical_cves_count: int
    high_cves_count: int
    bundle_sha256: str | None


class PackageRecordResponse(StrictBaseModel):
    """Stored package row returned for a host snapshot."""

    package_manager: str
    name: str
    source_package: str | None
    epoch: str | None
    version: str
    release: str | None
    arch: str
    extra: dict[str, Any] | None = None
