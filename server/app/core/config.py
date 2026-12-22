"""Application configuration loaded exclusively from environment variables."""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.vault import parse_keyring_json


class Settings(BaseSettings):
    """Runtime settings for HostGrid Control Plane."""

    model_config = SettingsConfigDict(
        env_prefix="",
        case_sensitive=False,
        extra="ignore",
    )

    hostgrid_env: Literal["development", "testing", "production"] = Field(
        default="development",
        alias="HOSTGRID_ENV",
    )
    hostgrid_jwt_secret: str = Field(
        default="",
        alias="HOSTGRID_JWT_SECRET",
    )
    hostgrid_jwt_expire_minutes: int = Field(
        default=15,
        alias="HOSTGRID_JWT_EXPIRE_MINUTES",
        ge=5,
        le=1440,
    )
    database_url: str = Field(
        default="sqlite+aiosqlite:///./hostgrid.db",
        alias="DATABASE_URL",
    )
    hostgrid_cors_origins: str = Field(
        default="http://127.0.0.1:8080,http://localhost:5173",
        alias="HOSTGRID_CORS_ORIGINS",
    )
    hostgrid_max_bundle_size_mb: int = Field(
        default=25,
        alias="HOSTGRID_MAX_BUNDLE_SIZE_MB",
        ge=1,
        le=100,
    )
    hostgrid_max_bundle_uncompressed_mb: int = Field(
        default=100,
        alias="HOSTGRID_MAX_BUNDLE_UNCOMPRESSED_MB",
        ge=1,
        le=500,
    )
    hostgrid_bundles_dir: str = Field(
        default="/var/lib/hostgrid/bundles",
        alias="HOSTGRID_BUNDLES_DIR",
    )
    hostgrid_cve_cache_dir: str = Field(
        default="/var/lib/hostgrid/cve-cache",
        alias="HOSTGRID_CVE_CACHE_DIR",
    )
    hostgrid_bundle_signing_pubkey_b64: str = Field(
        default="",
        alias="HOSTGRID_BUNDLE_SIGNING_PUBKEY_B64",
    )
    hostgrid_bundle_signing_privkey_b64: str = Field(
        default="",
        alias="HOSTGRID_BUNDLE_SIGNING_PRIVKEY_B64",
    )
    hostgrid_bootstrap_admin_username: str = Field(
        default="",
        alias="HOSTGRID_BOOTSTRAP_ADMIN_USERNAME",
    )
    hostgrid_bootstrap_admin_email: str = Field(
        default="",
        alias="HOSTGRID_BOOTSTRAP_ADMIN_EMAIL",
    )
    hostgrid_bootstrap_admin_password: str = Field(
        default="",
        alias="HOSTGRID_BOOTSTRAP_ADMIN_PASSWORD",
    )
    hostgrid_vault_active_kid: str = Field(
        default="k1",
        alias="HOSTGRID_VAULT_ACTIVE_KID",
    )
    hostgrid_vault_keyring_json: str = Field(
        default="",
        alias="HOSTGRID_VAULT_KEYRING_JSON",
    )
    hostgrid_max_failed_logins: int = Field(
        default=3,
        alias="HOSTGRID_MAX_FAILED_LOGINS",
        ge=3,
        le=20,
    )
    hostgrid_lockout_minutes: int = Field(
        default=15,
        alias="HOSTGRID_LOCKOUT_MINUTES",
        ge=1,
        le=1440,
    )
    hostgrid_password_history_depth: int = Field(
        default=5,
        alias="HOSTGRID_PASSWORD_HISTORY_DEPTH",
        ge=1,
        le=24,
    )
    hostgrid_auth_rate_limit_per_min: int = Field(
        default=20,
        alias="HOSTGRID_AUTH_RATE_LIMIT_PER_MIN",
        ge=1,
        le=1000,
    )
    hostgrid_rate_limit_backend: Literal["memory", "postgres"] = Field(
        default="memory",
        alias="HOSTGRID_RATE_LIMIT_BACKEND",
    )
    hostgrid_metrics_multiproc_dir: str = Field(
        default="",
        alias="HOSTGRID_METRICS_MULTIPROC_DIR",
    )
    hostgrid_trust_proxy_headers: bool = Field(
        default=False,
        alias="HOSTGRID_TRUST_PROXY_HEADERS",
    )
    hostgrid_trusted_proxy_cidrs: str = Field(
        default="",
        alias="HOSTGRID_TRUSTED_PROXY_CIDRS",
    )
    hostgrid_audit_hmac_key: str = Field(
        default="",
        alias="HOSTGRID_AUDIT_HMAC_KEY",
    )
    hostgrid_uvicorn_workers: int = Field(
        default=1,
        alias="HOSTGRID_UVICORN_WORKERS",
        ge=1,
        le=64,
    )
    hostgrid_session_max_lifetime_minutes: int = Field(
        default=480,
        alias="HOSTGRID_SESSION_MAX_LIFETIME_MINUTES",
        ge=15,
        le=1440,
    )
    hostgrid_metrics_token: str = Field(
        default="",
        alias="HOSTGRID_METRICS_TOKEN",
    )
    hostgrid_allow_private_webhooks: bool = Field(
        default=False,
        alias="HOSTGRID_ALLOW_PRIVATE_WEBHOOKS",
    )
    hostgrid_allow_insecure_webhooks: bool = Field(
        default=False,
        alias="HOSTGRID_ALLOW_INSECURE_WEBHOOKS",
    )
    hostgrid_webhook_timeout_sec: float = Field(
        default=5.0,
        alias="HOSTGRID_WEBHOOK_TIMEOUT_SEC",
        ge=0.5,
        le=60.0,
    )
    hostgrid_syslog_siem_url: str = Field(
        default="",
        alias="HOSTGRID_SYSLOG_SIEM_URL",
    )
    hostgrid_syslog_ca_cert: str = Field(
        default="",
        alias="HOSTGRID_SYSLOG_CA_CERT",
    )
    hostgrid_snapshot_retention_days: int = Field(
        default=90,
        alias="HOSTGRID_SNAPSHOT_RETENTION_DAYS",
        ge=7,
        le=3650,
    )
    hostgrid_min_snapshots_per_host: int = Field(
        default=5,
        alias="HOSTGRID_MIN_SNAPSHOTS_PER_HOST",
        ge=2,
        le=500,
    )
    hostgrid_alert_delivery_retention_days: int = Field(
        default=90,
        alias="HOSTGRID_ALERT_DELIVERY_RETENTION_DAYS",
        ge=7,
        le=3650,
    )
    hostgrid_idempotency_retention_days: int = Field(
        default=7,
        alias="HOSTGRID_IDEMPOTENCY_RETENTION_DAYS",
        ge=1,
        le=365,
    )
    hostgrid_enable_embedded_worker: bool = Field(
        default=True,
        alias="HOSTGRID_ENABLE_EMBEDDED_WORKER",
    )
    hostgrid_auto_prune_interval_minutes: int = Field(
        default=360,
        alias="HOSTGRID_AUTO_PRUNE_INTERVAL_MINUTES",
        ge=15,
        le=10080,
    )
    hostgrid_worker_poll_interval_sec: float = Field(
        default=5.0,
        alias="HOSTGRID_WORKER_POLL_INTERVAL_SEC",
        ge=0.2,
        le=300.0,
    )
    hostgrid_mcp_token: str = Field(
        default="",
        alias="HOSTGRID_MCP_TOKEN",
    )

    def _validate_production_guards(self) -> None:
        if self.hostgrid_env != "production":
            return
        if self.database_url.strip().lower().startswith("sqlite"):
            raise ValueError(
                "Production mode requires PostgreSQL; SQLite is forbidden in production."
            )
        if not self.hostgrid_vault_keyring_json.strip():
            raise ValueError(
                "HOSTGRID_VAULT_KEYRING_JSON must be configured when HOSTGRID_ENV=production."
            )
        if len(self.hostgrid_audit_hmac_key.strip()) < 32:
            raise ValueError(
                "HOSTGRID_AUDIT_HMAC_KEY (>= 32 chars) must be configured when "
                "HOSTGRID_ENV=production."
            )

    def _validate_runtime_invariants(self) -> None:
        if self.hostgrid_uvicorn_workers > 1 and self.hostgrid_rate_limit_backend == "memory":
            raise ValueError(
                "HOSTGRID_UVICORN_WORKERS > 1 requires HOSTGRID_RATE_LIMIT_BACKEND=postgres "
                "(fail-closed against per-worker memory rate limit bypass)."
            )
        if any(origin == "*" for origin in self.cors_origin_list):
            raise ValueError(
                "Wildcard '*' in HOSTGRID_CORS_ORIGINS is forbidden with credentialed CORS."
            )
        _ = self.trusted_proxy_networks

    @model_validator(mode="after")
    def _validate_secrets(self) -> Settings:
        if len(self.hostgrid_jwt_secret) < 32:
            raise ValueError(
                "HOSTGRID_JWT_SECRET must be set via environment and be at least 32 characters."
            )
        self._validate_production_guards()
        self._validate_runtime_invariants()
        if self.hostgrid_vault_keyring_json.strip():
            parse_keyring_json(self.hostgrid_vault_active_kid, self.hostgrid_vault_keyring_json)
        return self

    @property
    def cors_origin_list(self) -> list[str]:
        """Return parsed non-empty CORS origins."""
        return [o.strip() for o in self.hostgrid_cors_origins.split(",") if o.strip()]

    @property
    def trusted_proxy_networks(
        self,
    ) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        """Return parsed CIDR networks allowed to forward X-Forwarded-* headers."""
        nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw in self.hostgrid_trusted_proxy_cidrs.split(","):
            token = raw.strip()
            if token:
                nets.append(ipaddress.ip_network(token, strict=False))
        return tuple(nets)

    @property
    def max_bundle_bytes(self) -> int:
        """Maximum compressed bundle upload size in bytes."""
        return self.hostgrid_max_bundle_size_mb * 1024 * 1024

    @property
    def max_bundle_uncompressed_bytes(self) -> int:
        """Maximum uncompressed total bundle payload size in bytes."""
        return self.hostgrid_max_bundle_uncompressed_mb * 1024 * 1024


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings."""
    return Settings()
