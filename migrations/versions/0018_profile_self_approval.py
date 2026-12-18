# SPDX-License-Identifier: GPL-3.0-or-later
"""Self-approval leaves the profiles' versions for the profile itself.

Each profile takes the value of its current version; older versions keep it
as history only.

Revision ID: 0018
Revises: 0017
Create Date: 2026-12-18
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the column and carry each current version's value over."""
    op.add_column(
        "profiles",
        sa.Column("self_approval", sa.Boolean(), nullable=False, server_default="false"),
    )
    op.execute(
        "UPDATE profiles AS p SET self_approval = true FROM profile_versions AS v "
        "WHERE v.profile_id = p.id AND v.number = p.version "
        "AND v.content ->> 'self_approval' = 'true'"
    )


def downgrade() -> None:
    """Drop the column; the versions still hold what they held."""
    op.drop_column("profiles", "self_approval")
