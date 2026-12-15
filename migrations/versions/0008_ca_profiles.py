# SPDX-License-Identifier: GPL-3.0-or-later
"""Profiles for the certificates of CAs, and their versions.

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-15
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _created() -> sa.Column[sa.DateTime]:
    return sa.Column(
        "created", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


def upgrade() -> None:
    op.create_table(
        "ca_profiles",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        _created(),
        sa.CheckConstraint(
            "name ~ '^[a-z0-9][a-z0-9._-]{0,63}$'", name=op.f("ck_ca_profiles_name")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ca_profiles")),
        sa.UniqueConstraint("name", name=op.f("uq_ca_profiles_name")),
    )
    op.create_table(
        "ca_profile_versions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("profile_id", sa.Integer(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("content", postgresql.JSONB(), nullable=False),
        sa.Column("author", sa.Text(), nullable=False),
        _created(),
        sa.ForeignKeyConstraint(
            ["profile_id"],
            ["ca_profiles.id"],
            name=op.f("fk_ca_profile_versions_profile_id_ca_profiles"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ca_profile_versions")),
        sa.UniqueConstraint("profile_id", "number", name=op.f("uq_ca_profile_versions_profile_id")),
    )
    # The audit log of a ceremony names the version it used: a version never
    # changes. The function comes from revision 0004.
    op.execute(
        "CREATE TRIGGER ca_profile_versions_no_change "
        "BEFORE UPDATE OR DELETE ON ca_profile_versions "
        "FOR EACH ROW EXECUTE FUNCTION aineca_profile_version_immutable()"
    )
    op.execute(
        "CREATE TRIGGER ca_profile_versions_no_truncate BEFORE TRUNCATE ON ca_profile_versions "
        "FOR EACH STATEMENT EXECUTE FUNCTION aineca_profile_version_immutable()"
    )


def downgrade() -> None:
    op.drop_table("ca_profile_versions")
    op.drop_table("ca_profiles")
