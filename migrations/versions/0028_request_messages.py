# SPDX-License-Identifier: GPL-3.0-or-later
"""Messages between a request's author and the registration authority.

Revision ID: 0028
Revises: 0027
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0028"
down_revision: str | None = "0027"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the table, and when a request was rejected or withdrawn."""
    op.add_column(
        "certificate_requests",
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
    )
    # Requests closed before: rejected when decided, withdrawn at some time unknown.
    op.execute(
        "UPDATE certificate_requests SET closed_at = coalesce(decided_at, now()) "
        "WHERE status IN ('rejected', 'cancelled')"
    )
    op.create_table(
        "request_messages",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("request_id", sa.Integer(), nullable=False),
        sa.Column("author_id", sa.Integer(), nullable=True),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("mac_key", sa.LargeBinary(length=32), nullable=False),
        sa.Column(
            "created", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["author_id"],
            ["users.id"],
            name=op.f("fk_request_messages_author_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["request_id"],
            ["certificate_requests.id"],
            name=op.f("fk_request_messages_request_id_certificate_requests"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_request_messages")),
    )
    op.create_index(
        op.f("ix_request_messages_request_id"), "request_messages", ["request_id"], unique=False
    )
    op.create_index(
        op.f("ix_request_messages_author_id"), "request_messages", ["author_id"], unique=False
    )


def downgrade() -> None:
    """Remove them."""
    op.drop_index(op.f("ix_request_messages_author_id"), table_name="request_messages")
    op.drop_index(op.f("ix_request_messages_request_id"), table_name="request_messages")
    op.drop_table("request_messages")
    op.drop_column("certificate_requests", "closed_at")
