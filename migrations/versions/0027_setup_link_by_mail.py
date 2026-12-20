# SPDX-License-Identifier: GPL-3.0-or-later
"""Setup links sent by e-mail to subscribers.

Revision ID: 0027
Revises: 0026
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0027"
down_revision: str | None = "0026"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add what a message is for, who asked for it, and the account's choice."""
    op.add_column(
        "email_confirmations",
        sa.Column("purpose", sa.Text(), server_default="address", nullable=False),
    )
    op.add_column(
        "email_confirmations",
        sa.Column("actor", sa.Text(), server_default="", nullable=False),
    )
    op.create_check_constraint(
        op.f("ck_email_confirmations_purpose"),
        "email_confirmations",
        "purpose IN ('address', 'setup', 'resume')",
    )
    op.add_column(
        "users",
        sa.Column("setup_by_mail", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.add_column(
        "users",
        sa.Column("setup_by_hand", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    # Until now, a waiting link was handed over, but for a registration's.
    op.execute("UPDATE users SET setup_by_hand = true WHERE setup_hash IS NOT NULL")


def downgrade() -> None:
    """Remove them."""
    op.drop_column("users", "setup_by_hand")
    op.drop_column("users", "setup_by_mail")
    op.drop_constraint(op.f("ck_email_confirmations_purpose"), "email_confirmations", type_="check")
    op.drop_column("email_confirmations", "actor")
    op.drop_column("email_confirmations", "purpose")
