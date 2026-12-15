# SPDX-License-Identifier: GPL-3.0-or-later
"""Officers attached to profiles, and requests approved by several of them.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-15
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _created() -> sa.Column[sa.DateTime]:
    return sa.Column(
        "created", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


def _foreign(table: str, column: str, target: str, **kwargs: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [column], [f"{target}.id"], name=op.f(f"fk_{table}_{column}_{target}"), **kwargs
    )


def upgrade() -> None:
    op.add_column(
        "profiles", sa.Column("approvals", sa.Integer(), server_default="1", nullable=False)
    )
    op.create_check_constraint(op.f("ck_profiles_approvals"), "profiles", "approvals >= 1")
    for column in ("approvals_required", "round"):
        op.add_column(
            "certificate_requests",
            sa.Column(column, sa.Integer(), server_default="1", nullable=False),
        )
    op.create_table(
        "officers_everywhere",
        sa.Column("user_id", sa.Integer(), nullable=False),
        _created(),
        _foreign("officers_everywhere", "user_id", "users", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("user_id", name=op.f("pk_officers_everywhere")),
    )
    op.create_table(
        "profile_officers",
        sa.Column("profile_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        _created(),
        _foreign("profile_officers", "profile_id", "profiles"),
        _foreign("profile_officers", "user_id", "users", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("profile_id", "user_id", name=op.f("pk_profile_officers")),
    )
    op.create_index(op.f("ix_profile_officers_user_id"), "profile_officers", ["user_id"])
    op.create_table(
        "request_officers",
        sa.Column("request_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        _foreign("request_officers", "request_id", "certificate_requests"),
        _foreign("request_officers", "user_id", "users"),
        sa.PrimaryKeyConstraint("request_id", "user_id", name=op.f("pk_request_officers")),
    )
    op.create_index(op.f("ix_request_officers_user_id"), "request_officers", ["user_id"])
    op.create_table(
        "request_approvals",
        sa.Column("request_id", sa.Integer(), nullable=False),
        sa.Column("round", sa.Integer(), nullable=False),
        sa.Column("officer_id", sa.Integer(), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        _created(),
        _foreign("request_approvals", "request_id", "certificate_requests"),
        _foreign("request_approvals", "officer_id", "users"),
        sa.PrimaryKeyConstraint(
            "request_id", "round", "officer_id", name=op.f("pk_request_approvals")
        ),
    )
    # Requests filed before keep the rule of that time: any officer, one approval.
    op.execute(
        "INSERT INTO request_officers (request_id, user_id) "
        "SELECT r.id, u.user_id FROM certificate_requests r CROSS JOIN user_roles u "
        "WHERE u.role = 'ra' UNION "
        "SELECT id, decided_by_id FROM certificate_requests WHERE decided_by_id IS NOT NULL"
    )
    op.execute(
        "INSERT INTO request_approvals (request_id, round, officer_id, note, created) "
        "SELECT id, 1, decided_by_id, decision_reason, decided_at FROM certificate_requests "
        "WHERE status IN ('approved', 'issued')"
    )


def downgrade() -> None:
    # Refused: going back would lose who approved what.
    raise RuntimeError("approvals cannot be removed by a downgrade")
