# SPDX-License-Identifier: GPL-3.0-or-later
"""E-mail addresses and names that audit entries speak of, kept apart.

Revision ID: 0020
Revises: 0019
Create Date: 2026-12-18
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0020"
down_revision: str | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create the table; entries written before keep their values."""
    op.create_table(
        "audit_personal_values",
        sa.Column("ref", sa.Text(), nullable=False),
        sa.Column("key", sa.LargeBinary(length=32), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column(
            "created", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_audit_personal_values_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("ref", name=op.f("pk_audit_personal_values")),
    )
    op.create_index(op.f("ix_audit_personal_values_user_id"), "audit_personal_values", ["user_id"])


def downgrade() -> None:
    """Drop the table: the entries that point to it no longer show the values."""
    op.drop_index(op.f("ix_audit_personal_values_user_id"), table_name="audit_personal_values")
    op.drop_table("audit_personal_values")
