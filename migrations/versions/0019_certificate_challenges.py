# SPDX-License-Identifier: GPL-3.0-or-later
"""Pending proofs that an account holds a client certificate's key.

Revision ID: 0019
Revises: 0018
Create Date: 2026-12-18
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create the table; certificates registered before stay as they are."""
    op.create_table(
        "certificate_challenges",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("code_hash", sa.LargeBinary(length=32), nullable=False),
        sa.Column("expires", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_certificate_challenges_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_certificate_challenges")),
        sa.UniqueConstraint("code_hash", name=op.f("uq_certificate_challenges_code_hash")),
        sa.UniqueConstraint("user_id", name=op.f("uq_certificate_challenges_user_id")),
    )


def downgrade() -> None:
    """Drop the table: pending proofs are lost, registered certificates stay."""
    op.drop_table("certificate_challenges")
