# SPDX-License-Identifier: GPL-3.0-only
"""Add UNLOGGED rate_limit_hits table for shared multi-worker PostgreSQL rate limiting.

Revision ID: 0008_v030_pg_rate_limit
Revises: 0007_v030_outbox_and_jobs
Create Date: 2026-12-21 00:00:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0008_v030_pg_rate_limit"
down_revision = "0007_v030_outbox_and_jobs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create rate_limit_hits table (UNLOGGED on PostgreSQL for zero-WAL overhead)."""
    op.create_table(
        "rate_limit_hits",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("bucket_key", sa.String(length=128), nullable=False),
        sa.Column("hit_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_rate_limit_hits_bucket_hit_at",
        "rate_limit_hits",
        ["bucket_key", "hit_at"],
        unique=False,
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute(sa.text("ALTER TABLE rate_limit_hits SET UNLOGGED"))


def downgrade() -> None:
    """Drop rate_limit_hits table and index."""
    op.drop_index("ix_rate_limit_hits_bucket_hit_at", table_name="rate_limit_hits")
    op.drop_table("rate_limit_hits")
