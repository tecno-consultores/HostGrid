"""Add password_history_json column on users for 5-generation reuse prevention.

Revision ID: 0004_password_history
Revises: 0003_mfa_totp_vault
Create Date: 2026-11-28 00:00:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004_password_history"
down_revision = "0003_mfa_totp_vault"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Add password_history_json JSON column to users."""
    op.add_column(
        "users",
        sa.Column(
            "password_history_json",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
    )


def downgrade() -> None:
    """Drop password_history_json column from users."""
    op.drop_column("users", "password_history_json")
