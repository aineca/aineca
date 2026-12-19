# SPDX-License-Identifier: GPL-3.0-or-later
"""An address its owner proved to read belongs to one account.

Revision ID: 0024
Revises: 0023
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0024"
down_revision: str | None = "0023"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NAME = "uq_users_confirmed_email"
# The accounts sharing each confirmed address, the oldest first.
_SHARED = """
SELECT array_agg(username ORDER BY id), array_agg(id ORDER BY id) FROM users
WHERE email_verified IS NOT NULL
GROUP BY lower(email) HAVING count(*) > 1 ORDER BY min(id)
"""


def upgrade() -> None:
    """Make confirmed addresses unique, refusing if some are shared already.

    Raises:
        RuntimeError: If two accounts have confirmed the same address.
    """
    groups = op.get_bind().execute(sa.text(_SHARED)).all()
    if groups:
        names = "; ".join(", ".join(group[0]) for group in groups)
        others = ", ".join(str(int(number)) for group in groups for number in group[1][1:])
        # For the administrator to run; never run here, and holds whole numbers only.
        fix = f"UPDATE users SET email_verified = NULL WHERE id IN ({others})"  # noqa: S608  # nosec B608
        raise RuntimeError(
            f"these accounts share a confirmed e-mail address: {names}. Each address now "
            "belongs to one account. To keep it on the oldest account of each group, run "
            f"as the database owner: {fix}; then upgrade again. The others can then "
            "confirm an address of their own; with +, such as ana+admin@example.org, it "
            "is another address."
        )
    op.create_index(
        op.f(NAME),
        "users",
        [sa.text("lower(email)")],
        unique=True,
        postgresql_where=sa.text("email_verified IS NOT NULL"),
    )


def downgrade() -> None:
    """Allow shared confirmed addresses again."""
    op.drop_index(op.f(NAME), table_name="users")
