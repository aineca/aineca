# SPDX-License-Identifier: GPL-3.0-or-later
"""Names of tokens and keys, and the mail server's login and sender, kept apart.

Revision ID: 0022
Revises: 0021
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0022"
down_revision: str | None = "0021"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NAME = "ck_audit_personal_values_field"
TABLE = "audit_personal_values"
BEFORE = "field IN ('display_name', 'email', 'subject', 'issuer')"
AFTER = "field IN ('display_name', 'email', 'subject', 'issuer', 'name', 'username', 'sender')"


def upgrade() -> None:
    """Let the table hold the new fields; entries written before keep theirs."""
    op.drop_constraint(op.f(NAME), TABLE, type_="check")
    op.create_check_constraint(op.f(NAME), TABLE, AFTER)


def downgrade() -> None:
    """Go back, if no value of the new fields is held: dropping them would erase them.

    Raises:
        RuntimeError: If the table holds such values.
    """
    held = op.get_bind().execute(
        sa.text(
            "SELECT 1 FROM audit_personal_values "
            "WHERE field IN ('name', 'username', 'sender') LIMIT 1"
        )
    )
    if held.first():
        raise RuntimeError(
            "audit_personal_values holds names the audit log refers to: going back would erase them"
        )
    op.drop_constraint(op.f(NAME), TABLE, type_="check")
    op.create_check_constraint(op.f(NAME), TABLE, BEFORE)
