"""Initial HostGrid schema migration using explicit DDL.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-11-19 00:00:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def _create_identity_tables() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("failed_attempts", sa.Integer(), nullable=False),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("email"),
        sa.UniqueConstraint("username"),
    )
    op.create_table(
        "enrollment_tokens",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("label", sa.String(length=128), nullable=False),
        sa.Column("environment", sa.String(length=16), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("used_by_host_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash"),
    )


def _create_inventory_tables() -> None:
    op.create_table(
        "hosts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("machine_id_hash", sa.String(length=64), nullable=False),
        sa.Column("os_family", sa.String(length=32), nullable=False),
        sa.Column("os_name", sa.String(length=128), nullable=False),
        sa.Column("os_version", sa.String(length=64), nullable=False),
        sa.Column("kernel_version", sa.String(length=128), nullable=False),
        sa.Column("arch", sa.String(length=16), nullable=False),
        sa.Column("init_system", sa.String(length=32), nullable=False),
        sa.Column("connectivity_mode", sa.String(length=16), nullable=False),
        sa.Column("environment", sa.String(length=16), nullable=False),
        sa.Column("eol_status", sa.String(length=24), nullable=False),
        sa.Column("eol_date", sa.Date(), nullable=True),
        sa.Column("repo_access_ok", sa.Boolean(), nullable=True),
        sa.Column("last_hardening_index", sa.Integer(), nullable=True),
        sa.Column("last_hardening_delta", sa.Integer(), nullable=True),
        sa.Column("last_lynis_version", sa.String(length=32), nullable=True),
        sa.Column("critical_cves_count", sa.Integer(), nullable=False),
        sa.Column("high_cves_count", sa.Integer(), nullable=False),
        sa.Column("credential_hash", sa.String(length=64), nullable=True),
        sa.Column("capabilities_json", sa.JSON(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("machine_id_hash"),
    )
    op.create_index("ix_hosts_credential_hash", "hosts", ["credential_hash"], unique=False)
    op.create_index("ix_hosts_hostname", "hosts", ["hostname"], unique=False)

    op.create_table(
        "snapshots",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("host_id", sa.Uuid(), nullable=False),
        sa.Column("previous_snapshot_id", sa.Uuid(), nullable=True),
        sa.Column("ingestion_source", sa.String(length=24), nullable=False),
        sa.Column("agent_version", sa.String(length=32), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("hardening_index", sa.Integer(), nullable=True),
        sa.Column("lynis_version", sa.String(length=32), nullable=True),
        sa.Column("tests_executed", sa.Integer(), nullable=False),
        sa.Column("tests_skipped", sa.Integer(), nullable=False),
        sa.Column("warnings_count", sa.Integer(), nullable=False),
        sa.Column("suggestions_count", sa.Integer(), nullable=False),
        sa.Column("critical_cves_count", sa.Integer(), nullable=False),
        sa.Column("high_cves_count", sa.Integer(), nullable=False),
        sa.Column("raw_probe_json", sa.JSON(), nullable=False),
        sa.Column("raw_network_json", sa.JSON(), nullable=False),
        sa.Column("raw_services_json", sa.JSON(), nullable=False),
        sa.Column("raw_sysctl_json", sa.JSON(), nullable=False),
        sa.Column("raw_repos_json", sa.JSON(), nullable=False),
        sa.Column("bundle_sha256", sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(["host_id"], ["hosts.id"]),
        sa.ForeignKeyConstraint(["previous_snapshot_id"], ["snapshots.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_snapshots_host_id", "snapshots", ["host_id"], unique=False)


def _create_posture_tables() -> None:
    op.create_table(
        "snapshot_packages",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("snapshot_id", sa.Uuid(), nullable=False),
        sa.Column("package_manager", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("source_package", sa.String(length=255), nullable=True),
        sa.Column("epoch", sa.String(length=16), nullable=True),
        sa.Column("version", sa.String(length=128), nullable=False),
        sa.Column("release", sa.String(length=128), nullable=True),
        sa.Column("arch", sa.String(length=32), nullable=False),
        sa.ForeignKeyConstraint(["snapshot_id"], ["snapshots.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_snapshot_packages_name", "snapshot_packages", ["name"], unique=False)
    op.create_index(
        "ix_snapshot_packages_snapshot_id", "snapshot_packages", ["snapshot_id"], unique=False
    )
    op.create_index(
        "ix_snapshot_packages_source_package",
        "snapshot_packages",
        ["source_package"],
        unique=False,
    )

    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("snapshot_id", sa.Uuid(), nullable=False),
        sa.Column("host_id", sa.Uuid(), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("source_tool", sa.String(length=32), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("base_severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.String(length=16), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("evidence_json", sa.JSON(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("reference_ids_json", sa.JSON(), nullable=False),
        sa.Column("contextual_score", sa.Numeric(precision=5, scale=2), nullable=False),
        sa.Column("contextual_factors_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["host_id"], ["hosts.id"]),
        sa.ForeignKeyConstraint(["snapshot_id"], ["snapshots.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("snapshot_id", "fingerprint", name="uq_finding_snap_fp"),
    )
    op.create_index("ix_findings_fingerprint", "findings", ["fingerprint"], unique=False)
    op.create_index("ix_findings_host_id", "findings", ["host_id"], unique=False)
    op.create_index("ix_findings_snapshot_id", "findings", ["snapshot_id"], unique=False)

    op.create_table(
        "snapshot_drift_items",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("snapshot_id", sa.Uuid(), nullable=False),
        sa.Column("previous_snapshot_id", sa.Uuid(), nullable=True),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("previous_severity", sa.String(length=16), nullable=True),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["previous_snapshot_id"], ["snapshots.id"]),
        sa.ForeignKeyConstraint(["snapshot_id"], ["snapshots.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_snapshot_drift_items_fingerprint",
        "snapshot_drift_items",
        ["fingerprint"],
        unique=False,
    )
    op.create_index(
        "ix_snapshot_drift_items_snapshot_id",
        "snapshot_drift_items",
        ["snapshot_id"],
        unique=False,
    )


def _create_cve_and_catalog_tables() -> None:
    op.create_table(
        "cve_advisories",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("ecosystem", sa.String(length=64), nullable=False),
        sa.Column("package_name", sa.String(length=255), nullable=False),
        sa.Column("fixed_version", sa.String(length=128), nullable=True),
        sa.Column("advisory_status", sa.String(length=24), nullable=False),
        sa.Column("base_severity", sa.String(length=16), nullable=False),
        sa.Column("cvss_score", sa.Numeric(precision=4, scale=1), nullable=True),
        sa.Column("source_feed", sa.String(length=16), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("references_json", sa.JSON(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("ecosystem", "package_name", "cve_id", name="uq_cve_eco_pkg_id"),
    )
    op.create_index("ix_cve_advisories_cve_id", "cve_advisories", ["cve_id"], unique=False)
    op.create_index(
        "ix_cve_advisories_package_name", "cve_advisories", ["package_name"], unique=False
    )
    op.create_index(
        "ix_cve_ecosystem_pkg_id",
        "cve_advisories",
        ["ecosystem", "package_name", "cve_id"],
        unique=False,
    )

    op.create_table(
        "host_cve_matches",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("host_id", sa.Uuid(), nullable=False),
        sa.Column("snapshot_id", sa.Uuid(), nullable=False),
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("package_name", sa.String(length=255), nullable=False),
        sa.Column("installed_version", sa.String(length=128), nullable=False),
        sa.Column("fixed_version", sa.String(length=128), nullable=True),
        sa.Column("effective_severity", sa.String(length=16), nullable=False),
        sa.Column("exposed_network", sa.Boolean(), nullable=False),
        sa.Column("exposed_ports_json", sa.JSON(), nullable=False),
        sa.Column("contextual_score", sa.Numeric(precision=5, scale=2), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["host_id"], ["hosts.id"]),
        sa.ForeignKeyConstraint(["snapshot_id"], ["snapshots.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_host_cve_matches_cve_id", "host_cve_matches", ["cve_id"], unique=False)
    op.create_index("ix_host_cve_matches_host_id", "host_cve_matches", ["host_id"], unique=False)
    op.create_index(
        "ix_host_cve_matches_package_name", "host_cve_matches", ["package_name"], unique=False
    )
    op.create_index(
        "ix_host_cve_matches_snapshot_id", "host_cve_matches", ["snapshot_id"], unique=False
    )

    op.create_table(
        "eol_catalog",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("os_family", sa.String(length=32), nullable=False),
        sa.Column("os_version", sa.String(length=64), nullable=False),
        sa.Column("codename", sa.String(length=64), nullable=True),
        sa.Column("release_date", sa.Date(), nullable=True),
        sa.Column("standard_eol_date", sa.Date(), nullable=False),
        sa.Column("extended_eol_date", sa.Date(), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("os_family", "os_version", name="uq_eol_os_ver"),
    )
    op.create_table(
        "tool_bundles",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tool_name", sa.String(length=64), nullable=False),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("arch", sa.String(length=32), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("signature_b64", sa.Text(), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tool_name", "version", "arch", name="uq_tool_ver_arch"),
    )


def _create_governance_and_audit_tables() -> None:
    op.create_table(
        "audit_logs",
        sa.Column("seq_num", sa.BigInteger(), autoincrement=False, nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor_id", sa.Uuid(), nullable=True),
        sa.Column("actor_username", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=False),
        sa.Column("details_json", sa.JSON(), nullable=False),
        sa.Column("prev_record_hash", sa.String(length=64), nullable=False),
        sa.Column("record_hash", sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint("seq_num"),
        sa.UniqueConstraint("id"),
        sa.UniqueConstraint("record_hash"),
    )
    op.create_table(
        "patch_plans",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("target_host_ids_json", sa.JSON(), nullable=False),
        sa.Column("packages_json", sa.JSON(), nullable=False),
        sa.Column("canary_percent", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("dry_run_report_json", sa.JSON(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "patch_approvals",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("patch_plan_id", sa.Uuid(), nullable=False),
        sa.Column("approver_id", sa.Uuid(), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["approver_id"], ["users.id"]),
        sa.ForeignKeyConstraint(["patch_plan_id"], ["patch_plans.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "idempotency_records",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("idempotency_key", sa.String(length=64), nullable=False),
        sa.Column("endpoint", sa.String(length=64), nullable=False),
        sa.Column("actor_scope", sa.String(length=128), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("response_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("idempotency_key", "endpoint", "actor_scope", name="uq_idempotency_key_scope"),
    )
    op.create_index(
        "ix_idempotency_records_idempotency_key",
        "idempotency_records",
        ["idempotency_key"],
        unique=False,
    )


def upgrade() -> None:
    """Create all initial HostGrid tables with explicit DDL."""
    _create_identity_tables()
    _create_inventory_tables()
    _create_posture_tables()
    _create_cve_and_catalog_tables()
    _create_governance_and_audit_tables()


def downgrade() -> None:
    """Drop all initial HostGrid tables in FK-safe reverse order."""
    op.drop_index("ix_idempotency_records_idempotency_key", table_name="idempotency_records")
    op.drop_table("idempotency_records")
    op.drop_table("patch_approvals")
    op.drop_table("patch_plans")
    op.drop_table("audit_logs")
    op.drop_table("tool_bundles")
    op.drop_table("eol_catalog")
    op.drop_index("ix_host_cve_matches_snapshot_id", table_name="host_cve_matches")
    op.drop_index("ix_host_cve_matches_package_name", table_name="host_cve_matches")
    op.drop_index("ix_host_cve_matches_host_id", table_name="host_cve_matches")
    op.drop_index("ix_host_cve_matches_cve_id", table_name="host_cve_matches")
    op.drop_table("host_cve_matches")
    op.drop_index("ix_cve_ecosystem_pkg_id", table_name="cve_advisories")
    op.drop_index("ix_cve_advisories_package_name", table_name="cve_advisories")
    op.drop_index("ix_cve_advisories_cve_id", table_name="cve_advisories")
    op.drop_table("cve_advisories")
    op.drop_index("ix_snapshot_drift_items_snapshot_id", table_name="snapshot_drift_items")
    op.drop_index("ix_snapshot_drift_items_fingerprint", table_name="snapshot_drift_items")
    op.drop_table("snapshot_drift_items")
    op.drop_index("ix_findings_snapshot_id", table_name="findings")
    op.drop_index("ix_findings_host_id", table_name="findings")
    op.drop_index("ix_findings_fingerprint", table_name="findings")
    op.drop_table("findings")
    op.drop_index("ix_snapshot_packages_source_package", table_name="snapshot_packages")
    op.drop_index("ix_snapshot_packages_snapshot_id", table_name="snapshot_packages")
    op.drop_index("ix_snapshot_packages_name", table_name="snapshot_packages")
    op.drop_table("snapshot_packages")
    op.drop_index("ix_snapshots_host_id", table_name="snapshots")
    op.drop_table("snapshots")
    op.drop_index("ix_hosts_hostname", table_name="hosts")
    op.drop_index("ix_hosts_credential_hash", table_name="hosts")
    op.drop_table("hosts")
    op.drop_table("enrollment_tokens")
    op.drop_table("users")
