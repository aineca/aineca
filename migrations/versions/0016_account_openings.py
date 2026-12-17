# SPDX-License-Identifier: GPL-3.0-or-later
"""Who created or reset an account for its owner, and when.

For a while after, their approval of the owner's requests counts as the
owner's own (ADR 0037).

Revision ID: 0016
Revises: 0015
Create Date: 2026-12-17
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _foreign(column: str, ondelete: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [column],
        ["users.id"],
        name=op.f(f"fk_account_openings_{column}_users"),
        ondelete=ondelete,
    )


def upgrade() -> None:
    op.create_table(
        "account_openings",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("opened_by_id", sa.Integer(), nullable=True),
        sa.Column(
            "at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        _foreign("user_id", "CASCADE"),
        _foreign("opened_by_id", "SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_account_openings")),
    )
    op.create_index(op.f("ix_account_openings_user_id"), "account_openings", ["user_id"])


def downgrade() -> None:
    op.drop_table("account_openings")
