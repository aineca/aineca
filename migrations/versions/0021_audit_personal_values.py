# SPDX-License-Identifier: GPL-3.0-or-later
"""E-mail addresses and names that audit entries speak of, kept apart.

Revision ID: 0021
Revises: 0020
Create Date: 2026-12-18
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0021"
down_revision: str | None = "0020"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create the table; entries written before keep their values."""
    op.create_table(
        "audit_personal_values",
        sa.Column("ref", sa.Text(), nullable=False),
        sa.Column("key", sa.LargeBinary(length=32), nullable=False),
        sa.Column("field", sa.Text(), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column(
            "created", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_audit_personal_values_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("ref", name=op.f("pk_audit_personal_values")),
        sa.CheckConstraint("length(key) = 32", name=op.f("ck_audit_personal_values_key_length")),
        sa.CheckConstraint(
            "field IN ('display_name', 'email', 'subject', 'issuer')",
            name=op.f("ck_audit_personal_values_field"),
        ),
    )
    op.create_index(op.f("ix_audit_personal_values_user_id"), "audit_personal_values", ["user_id"])


def downgrade() -> None:
    """Drop the table, if empty: dropping values would erase them unrecorded.

    Raises:
        RuntimeError: If the table holds values.
    """
    if op.get_bind().execute(sa.text("SELECT 1 FROM audit_personal_values LIMIT 1")).first():
        raise RuntimeError(
            "audit_personal_values holds values the audit log refers to: going back "
            "would erase them"
        )
    op.drop_index(op.f("ix_audit_personal_values_user_id"), table_name="audit_personal_values")
    op.drop_table("audit_personal_values")
