# SPDX-License-Identifier: GPL-3.0-or-later
"""Proposals about an account: giving the CA administrator role, resetting one.

Revision ID: 0029
Revises: 0028
Create Date: 2026-12-20
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0029"
down_revision: str | None = "0028"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

KINDS_BEFORE = "kind IN ('ca.revoke', 'ca.update', 'profile.exception')"
KINDS = "kind IN ('ca.revoke', 'ca.update', 'profile.exception', 'user.ca', 'user.reset')"
WHAT_BEFORE = (
    "(kind = 'ca.revoke' AND authority_id IS NOT NULL AND profile_id IS NULL "
    "AND reason <> '') OR (kind = 'ca.update' AND authority_id IS NOT NULL "
    "AND profile_id IS NULL AND content IS NOT NULL AND content_sha256 IS NOT NULL) "
    "OR (kind = 'profile.exception' AND profile_id IS NOT NULL "
    "AND authority_id IS NULL AND base_version IS NOT NULL AND content IS NOT NULL "
    "AND content_sha256 IS NOT NULL)"
)
WHAT = (
    "(kind IN ('ca.revoke', 'ca.update', 'profile.exception') AND user_id IS NULL "
    f"AND ({WHAT_BEFORE})) "
    "OR (kind = 'user.ca' AND user_id IS NOT NULL AND authority_id IS NULL "
    "AND profile_id IS NULL) "
    "OR (kind = 'user.reset' AND user_id IS NOT NULL AND authority_id IS NULL "
    "AND profile_id IS NULL AND content_sha256 IS NOT NULL)"
)


def upgrade() -> None:
    """Let a proposal name an account, one open of each kind at a time."""
    op.add_column("proposals", sa.Column("user_id", sa.Integer(), nullable=True))
    op.create_foreign_key(
        op.f("fk_proposals_user_id_users"),
        "proposals",
        "users",
        ["user_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.drop_constraint(op.f("ck_proposals_kind"), "proposals", type_="check")
    op.create_check_constraint(op.f("ck_proposals_kind"), "proposals", KINDS)
    op.drop_constraint(op.f("ck_proposals_what"), "proposals", type_="check")
    op.create_check_constraint(op.f("ck_proposals_what"), "proposals", WHAT)
    op.create_index(
        "uq_proposals_open_user",
        "proposals",
        ["user_id", "kind"],
        unique=True,
        postgresql_where=sa.text("status = 'open' AND user_id IS NOT NULL"),
    )


def downgrade() -> None:
    """Drop the proposals about accounts, and the column."""
    op.drop_index("uq_proposals_open_user", table_name="proposals")
    op.execute("DELETE FROM proposals WHERE user_id IS NOT NULL")
    op.drop_constraint(op.f("ck_proposals_what"), "proposals", type_="check")
    op.create_check_constraint(op.f("ck_proposals_what"), "proposals", WHAT_BEFORE)
    op.drop_constraint(op.f("ck_proposals_kind"), "proposals", type_="check")
    op.create_check_constraint(op.f("ck_proposals_kind"), "proposals", KINDS_BEFORE)
    op.drop_constraint(op.f("fk_proposals_user_id_users"), "proposals", type_="foreignkey")
    op.drop_column("proposals", "user_id")
