# SPDX-License-Identifier: GPL-3.0-or-later
"""Sign-in locks per account and client address, instead of per account.

Revision ID: 0011
Revises: 0010
Create Date: 2026-12-17
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "signin_failures",
        # The name as typed (or "-"), so that unknown names lock alike.
        sa.Column("account", sa.Text(), nullable=False),
        sa.Column("address", sa.Text(), nullable=False),
        sa.Column("failures", sa.Integer(), nullable=False),
        sa.Column("second_failures", sa.Integer(), server_default="0", nullable=False),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_failure", sa.DateTime(timezone=True), nullable=False),
        # The WebAuthn challenge sent to the pair, taken once.
        sa.Column("challenge_sha256", sa.LargeBinary(32), nullable=True),
        sa.PrimaryKeyConstraint("account", "address"),
    )
    op.create_index("ix_signin_failures_last_failure", "signin_failures", ["last_failure"])
    # Locks on whole accounts are dropped (ADR 0038).
    op.drop_column("users", "failed_logins")
    op.drop_column("users", "locked_until")


def downgrade() -> None:
    op.add_column(
        "users",
        sa.Column("failed_logins", sa.Integer(), server_default="0", nullable=False),
    )
    op.alter_column("users", "failed_logins", server_default=None)
    op.add_column("users", sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True))
    op.drop_index("ix_signin_failures_last_failure", table_name="signin_failures")
    op.drop_table("signin_failures")
