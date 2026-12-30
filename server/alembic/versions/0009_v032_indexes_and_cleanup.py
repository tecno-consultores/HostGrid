# SPDX-License-Identifier: GPL-3.0-only
"""Add operational prune/lease indexes and drop redundant cve_advisories index.

Revision ID: 0009_v032_indexes_and_cleanup
Revises: 0008_v030_pg_rate_limit
Create Date: 2026-12-29 00:00:00
"""

from __future__ import annotations

from contextlib import AbstractContextManager, nullcontext

import sqlalchemy as sa
from alembic import op

revision = "0009_v032_indexes_and_cleanup"
down_revision = "0008_v030_pg_rate_limit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create operational query indexes concurrently and drop redundant CVE index."""
    is_pg = op.get_bind().dialect.name == "postgresql"
    ctx: AbstractContextManager[None] = (
        op.get_context().autocommit_block() if is_pg else nullcontext()
    )
    with ctx:
        if is_pg:
            op.execute(sa.text("SET lock_timeout = '5s'"))
        try:
            op.create_index(
                "ix_rate_limit_hits_hit_at",
                "rate_limit_hits",
                ["hit_at"],
                unique=False,
                postgresql_concurrently=True,
            )
            op.create_index(
                "ix_background_jobs_status_locked_at",
                "background_jobs",
                ["status", "locked_at"],
                unique=False,
                postgresql_concurrently=True,
            )
            op.create_index(
                "ix_webhook_outbox_status_updated_at",
                "webhook_outbox",
                ["status", "updated_at"],
                unique=False,
                postgresql_concurrently=True,
            )
            op.drop_index(
                "ix_cve_ecosystem_pkg_id",
                table_name="cve_advisories",
                postgresql_concurrently=True,
            )
        finally:
            if is_pg:
                op.execute(sa.text("RESET lock_timeout"))


def downgrade() -> None:
    """Restore redundant CVE index and drop v0.3.2 operational indexes."""
    is_pg = op.get_bind().dialect.name == "postgresql"
    ctx: AbstractContextManager[None] = (
        op.get_context().autocommit_block() if is_pg else nullcontext()
    )
    with ctx:
        if is_pg:
            op.execute(sa.text("SET lock_timeout = '5s'"))
        try:
            op.create_index(
                "ix_cve_ecosystem_pkg_id",
                "cve_advisories",
                ["ecosystem", "package_name", "cve_id"],
                unique=False,
                postgresql_concurrently=True,
            )
            op.drop_index(
                "ix_webhook_outbox_status_updated_at",
                table_name="webhook_outbox",
                postgresql_concurrently=True,
            )
            op.drop_index(
                "ix_background_jobs_status_locked_at",
                table_name="background_jobs",
                postgresql_concurrently=True,
            )
            op.drop_index(
                "ix_rate_limit_hits_hit_at",
                table_name="rate_limit_hits",
                postgresql_concurrently=True,
            )
        finally:
            if is_pg:
                op.execute(sa.text("RESET lock_timeout"))
