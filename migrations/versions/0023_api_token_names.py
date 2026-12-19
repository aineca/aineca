# SPDX-License-Identifier: GPL-3.0-or-later
"""The names each account gave its API tokens, kept once the tokens are gone.

Revision ID: 0023
Revises: 0022
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# The digest the application checks against, from the same code.
from aineca.tokennames import name_digest

revision: str = "0023"
down_revision: str | None = "0022"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Names in earlier entries, in clear, or kept apart by reference since 0022.
_EARLIER = """
SELECT u.id, e.details ->> 'name' FROM audit_entries e
JOIN users u ON e.target = 'user:' || u.username
WHERE e.action = 'auth.token.create' AND jsonb_typeof(e.details -> 'name') = 'string'
UNION ALL
SELECT p.user_id, p.value FROM audit_entries e
JOIN audit_personal_values p ON p.ref = e.details -> 'name' ->> 'personal'
WHERE e.action = 'auth.token.create' AND p.user_id IS NOT NULL
"""


def upgrade() -> None:
    """Create the table, with the names of today's tokens and of past ones.

    Past tokens are known from the audit entries that created them.
    """
    table = op.create_table(
        "api_token_names",
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("digest", sa.LargeBinary(length=32), nullable=False),
        sa.CheckConstraint("length(digest) = 32", name=op.f("ck_api_token_names_digest_length")),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_api_token_names_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("user_id", "digest", name=op.f("pk_api_token_names")),
    )
    bind = op.get_bind()
    found = bind.execute(sa.text("SELECT user_id, name FROM api_tokens")).all()
    found += bind.execute(sa.text(_EARLIER)).all()
    rows = {(user_id, name_digest(user_id, name)) for user_id, name in found if name}
    if rows:
        op.bulk_insert(table, [{"user_id": user_id, "digest": digest} for user_id, digest in rows])


def downgrade() -> None:
    """Drop the table: tokens may then take names used before."""
    op.drop_table("api_token_names")
