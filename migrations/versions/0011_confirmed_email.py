# SPDX-License-Identifier: GPL-3.0-or-later
"""The last address an account's owner confirmed, kept when the address changes.

A reset is told there, even after someone else typed another address.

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
    op.add_column("users", sa.Column("confirmed_email", sa.Text(), nullable=True))
    op.execute("UPDATE users SET confirmed_email = email WHERE email_verified IS NOT NULL")


def downgrade() -> None:
    op.drop_column("users", "confirmed_email")
