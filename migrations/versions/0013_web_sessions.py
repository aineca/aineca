# SPDX-License-Identifier: GPL-3.0-or-later
"""Sessions kept on the server, and the roles of each API token.

A session cookie now names a row, which signing out deletes, so that a
copy of the cookie is worth nothing once its owner signed out. A token
acts with the roles chosen when it was made, among its owner's; tokens
made before keep the roles their owner holds now.

Revision ID: 0013
Revises: 0012
Create Date: 2026-12-17
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0013"
down_revision: str | None = "0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "web_sessions",
        sa.Column("id_hash", sa.LargeBinary(32), primary_key=True),
        sa.Column(
            "user_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "started",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )
    op.create_index("ix_web_sessions_user_id", "web_sessions", ["user_id"])
    op.create_index("ix_web_sessions_started", "web_sessions", ["started"])
    op.add_column("api_tokens", sa.Column("roles", postgresql.ARRAY(sa.Text())))
    op.execute(
        "UPDATE api_tokens SET roles = ARRAY("
        "SELECT role FROM user_roles WHERE user_roles.user_id = api_tokens.user_id ORDER BY role)"
    )
    op.alter_column("api_tokens", "roles", nullable=False)


def downgrade() -> None:
    op.drop_column("api_tokens", "roles")
    op.drop_index("ix_web_sessions_started", table_name="web_sessions")
    op.drop_index("ix_web_sessions_user_id", table_name="web_sessions")
    op.drop_table("web_sessions")
