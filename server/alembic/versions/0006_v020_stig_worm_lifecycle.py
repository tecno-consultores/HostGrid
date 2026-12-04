# SPDX-License-Identifier: GPL-3.0-only
"""Harden WORM immutability trigger on PG, link enrollment_tokens FK, and add hosts.gpg_verified.

Revision ID: 0006_v020_stig_worm_lifecycle
Revises: 0005_alert_webhooks
Create Date: 2026-12-04 00:00:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0006_v020_stig_worm_lifecycle"
down_revision = "0005_alert_webhooks"
branch_labels = None
depends_on = None

_PG_WORM_FUNCTION_SQL = """
CREATE OR REPLACE FUNCTION prevent_worm_audit_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only WORM: % is forbidden', TG_OP
        USING ERRCODE = '55000';
END;
$$;
"""

_PG_DROP_WORM_TRIGGER_SQL = "DROP TRIGGER IF EXISTS trg_audit_logs_worm_immutable ON audit_logs"

_PG_CREATE_WORM_TRIGGER_SQL = """
CREATE TRIGGER trg_audit_logs_worm_immutable
BEFORE UPDATE OR DELETE ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION prevent_worm_audit_mutation()
"""


def _is_postgres() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def upgrade() -> None:
    """Add hosts.gpg_verified, enrollment_tokens host FK, and PostgreSQL WORM trigger."""
    op.add_column("hosts", sa.Column("gpg_verified", sa.Boolean(), nullable=True))
    op.create_index(
        "ix_enrollment_tokens_used_by_host_id",
        "enrollment_tokens",
        ["used_by_host_id"],
        unique=False,
    )
    if _is_postgres():
        op.create_foreign_key(
            "fk_enrollment_tokens_used_by_host_id",
            "enrollment_tokens",
            "hosts",
            ["used_by_host_id"],
            ["id"],
            ondelete="SET NULL",
        )
        op.execute(sa.text(_PG_WORM_FUNCTION_SQL))
        op.execute(sa.text(_PG_DROP_WORM_TRIGGER_SQL))
        op.execute(sa.text(_PG_CREATE_WORM_TRIGGER_SQL))


def downgrade() -> None:
    """Remove PostgreSQL WORM trigger, enrollment_tokens host FK, and hosts.gpg_verified."""
    if _is_postgres():
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_audit_logs_worm_immutable ON audit_logs;"))
        op.execute(sa.text("DROP FUNCTION IF EXISTS prevent_worm_audit_mutation();"))
        op.drop_constraint(
            "fk_enrollment_tokens_used_by_host_id",
            "enrollment_tokens",
            type_="foreignkey",
        )
    op.drop_index("ix_enrollment_tokens_used_by_host_id", table_name="enrollment_tokens")
    op.drop_column("hosts", "gpg_verified")
