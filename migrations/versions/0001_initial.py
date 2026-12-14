# SPDX-License-Identifier: GPL-3.0-or-later
"""Initial, empty schema.

Revision ID: 0001
Revises:
Create Date: 2026-12-14
"""

from __future__ import annotations

from collections.abc import Sequence

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
