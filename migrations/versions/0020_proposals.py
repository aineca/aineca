# SPDX-License-Identifier: GPL-3.0-or-later
"""Actions that two CA administrators take: one proposes, another approves.

Also which imported CRL revoked a CA, so that only its issuer lists it.

Revision ID: 0020
Revises: 0019
Create Date: 2026-12-18
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0020"
down_revision: str | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create the table; nothing is proposed yet. CAs revoked before stay as they are."""
    op.add_column(
        "certificate_authorities",
        sa.Column("revoked_through_id", sa.Integer(), nullable=True),
    )
    op.create_foreign_key(
        op.f("fk_certificate_authorities_revoked_through_id_certificate_authorities"),
        "certificate_authorities",
        "certificate_authorities",
        ["revoked_through_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_table(
        "proposals",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("authority_id", sa.Integer(), nullable=True),
        sa.Column("profile_id", sa.Integer(), nullable=True),
        sa.Column("base_version", sa.Integer(), nullable=True),
        sa.Column("content", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("content_sha256", sa.LargeBinary(length=32), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("proposed_by_id", sa.Integer(), nullable=False),
        sa.Column(
            "proposed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("decided_by_id", sa.Integer(), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "kind IN ('ca.revoke', 'ca.update', 'profile.exception')",
            name=op.f("ck_proposals_kind"),
        ),
        sa.CheckConstraint(
            "status IN ('open', 'done', 'withdrawn', 'ended')", name=op.f("ck_proposals_status")
        ),
        sa.CheckConstraint(
            "(kind = 'ca.revoke' AND authority_id IS NOT NULL AND profile_id IS NULL "
            "AND reason <> '') OR (kind = 'ca.update' AND authority_id IS NOT NULL "
            "AND profile_id IS NULL AND content IS NOT NULL AND content_sha256 IS NOT NULL) "
            "OR (kind = 'profile.exception' AND profile_id IS NOT NULL "
            "AND authority_id IS NULL AND base_version IS NOT NULL AND content IS NOT NULL "
            "AND content_sha256 IS NOT NULL)",
            name=op.f("ck_proposals_what"),
        ),
        sa.CheckConstraint(
            "(status = 'done') = (decided_by_id IS NOT NULL)", name=op.f("ck_proposals_decided")
        ),
        sa.ForeignKeyConstraint(
            ["authority_id"],
            ["certificate_authorities.id"],
            name=op.f("fk_proposals_authority_id_certificate_authorities"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["profile_id"],
            ["profiles.id"],
            name=op.f("fk_proposals_profile_id_profiles"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["proposed_by_id"], ["users.id"], name=op.f("fk_proposals_proposed_by_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["decided_by_id"], ["users.id"], name=op.f("fk_proposals_decided_by_id_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_proposals")),
    )
    op.create_index(
        "uq_proposals_open_authority",
        "proposals",
        ["authority_id", "kind"],
        unique=True,
        postgresql_where=sa.text("status = 'open' AND authority_id IS NOT NULL"),
    )
    op.create_index(
        "uq_proposals_open_profile",
        "proposals",
        ["profile_id"],
        unique=True,
        postgresql_where=sa.text("status = 'open' AND profile_id IS NOT NULL"),
    )


def downgrade() -> None:
    """Drop the table: open proposals are lost, and nothing they would have done.

    Which imported CRL revoked a CA is forgotten: its other issuers list it again.
    """
    op.drop_table("proposals")
    op.drop_column("certificate_authorities", "revoked_through_id")
