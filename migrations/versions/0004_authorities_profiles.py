# SPDX-License-Identifier: GPL-3.0-or-later
"""Certification authorities, certificate profiles and their versions.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-15
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NAME = "name ~ '^[a-z0-9][a-z0-9._-]{0,63}$'"


def _created() -> sa.Column[sa.DateTime]:
    return sa.Column(
        "created", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


def upgrade() -> None:
    op.create_table(
        "certificate_authorities",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("parent_id", sa.Integer(), nullable=True),
        sa.Column("certificate", sa.LargeBinary(), nullable=False),
        sa.Column("fingerprint", sa.LargeBinary(32), nullable=False),
        sa.Column("public_key_sha256", sa.LargeBinary(32), nullable=False),
        sa.Column("subject", sa.Text(), nullable=False),
        sa.Column("serial", sa.Text(), nullable=False),
        sa.Column("algorithm", sa.Text(), nullable=False),
        sa.Column("path_length", sa.Integer(), nullable=True),
        sa.Column("not_before", sa.DateTime(timezone=True), nullable=False),
        sa.Column("not_after", sa.DateTime(timezone=True), nullable=False),
        _created(),
        sa.CheckConstraint(NAME, name=op.f("ck_certificate_authorities_name")),
        sa.ForeignKeyConstraint(
            ["parent_id"],
            ["certificate_authorities.id"],
            name=op.f("fk_certificate_authorities_parent_id_certificate_authorities"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_certificate_authorities")),
        sa.UniqueConstraint("name", name=op.f("uq_certificate_authorities_name")),
        sa.UniqueConstraint("fingerprint", name=op.f("uq_certificate_authorities_fingerprint")),
    )
    op.create_index(
        op.f("ix_certificate_authorities_parent_id"), "certificate_authorities", ["parent_id"]
    )
    op.create_table(
        "profiles",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        _created(),
        sa.CheckConstraint(NAME, name=op.f("ck_profiles_name")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_profiles")),
        sa.UniqueConstraint("name", name=op.f("uq_profiles_name")),
    )
    op.create_table(
        "profile_versions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("profile_id", sa.Integer(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("content", postgresql.JSONB(), nullable=False),
        sa.Column("author", sa.Text(), nullable=False),
        _created(),
        sa.ForeignKeyConstraint(
            ["profile_id"], ["profiles.id"], name=op.f("fk_profile_versions_profile_id_profiles")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_profile_versions")),
        sa.UniqueConstraint("profile_id", "number", name=op.f("uq_profile_versions_profile_id")),
    )
    # Certificates will name the version they were issued under, so a version
    # never changes and never goes away.
    op.execute(
        """
        CREATE FUNCTION aineca_profile_version_immutable() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'profile versions cannot be changed (%)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER profile_versions_no_change BEFORE UPDATE OR DELETE ON profile_versions "
        "FOR EACH ROW EXECUTE FUNCTION aineca_profile_version_immutable()"
    )
    op.execute(
        "CREATE TRIGGER profile_versions_no_truncate BEFORE TRUNCATE ON profile_versions "
        "FOR EACH STATEMENT EXECUTE FUNCTION aineca_profile_version_immutable()"
    )


def downgrade() -> None:
    op.drop_table("profile_versions")
    op.execute("DROP FUNCTION aineca_profile_version_immutable()")
    op.drop_table("profiles")
    op.drop_table("certificate_authorities")
