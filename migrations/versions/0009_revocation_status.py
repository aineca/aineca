# SPDX-License-Identifier: GPL-3.0-or-later
"""CRLs, OCSP responses, and revocation requests of subscribers.

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-15
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _time(name: str, *, nullable: bool = False) -> sa.Column[sa.DateTime]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def _created() -> sa.Column[sa.DateTime]:
    return sa.Column(
        "created", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


def _of_authority(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["authority_id"],
        ["certificate_authorities.id"],
        name=op.f(f"fk_{table}_authority_id_certificate_authorities"),
        ondelete="CASCADE",
    )


def upgrade() -> None:
    op.add_column("certificate_authorities", _time("revoked_at", nullable=True))
    op.add_column(
        "certificate_authorities", sa.Column("revocation_reason", sa.Text(), nullable=True)
    )
    op.create_table(
        "crls",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("authority_id", sa.Integer(), nullable=False),
        sa.Column("number", sa.BigInteger(), nullable=False),
        _time("this_update"),
        _time("next_update"),
        sa.Column("entries", sa.Integer(), nullable=False),
        sa.Column("entries_sha256", sa.LargeBinary(32), nullable=False),
        sa.Column("imported", sa.Boolean(), nullable=False),
        sa.Column("crl", sa.LargeBinary(), nullable=False),
        sa.Column("fingerprint", sa.LargeBinary(32), nullable=False),
        _created(),
        _of_authority("crls"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_crls")),
        sa.UniqueConstraint("authority_id", "number", name=op.f("uq_crls_authority_id")),
    )
    op.create_table(
        "ocsp_responders",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("authority_id", sa.Integer(), nullable=False),
        sa.Column("public_key_sha256", sa.LargeBinary(32), nullable=False),
        sa.Column("serial", sa.Text(), nullable=False),
        sa.Column("certificate", sa.LargeBinary(), nullable=False),
        _time("not_before"),
        _time("not_after"),
        _of_authority("ocsp_responders"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ocsp_responders")),
    )
    op.create_index(op.f("ix_ocsp_responders_authority_id"), "ocsp_responders", ["authority_id"])
    op.create_table(
        "ocsp_responses",
        sa.Column("certificate_id", sa.Integer(), nullable=False),
        sa.Column("hash", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        _time("this_update"),
        _time("next_update"),
        sa.Column("response", sa.LargeBinary(), nullable=False),
        sa.CheckConstraint("status IN ('good', 'revoked')", name=op.f("ck_ocsp_responses_status")),
        sa.CheckConstraint("hash IN ('sha1', 'sha256')", name=op.f("ck_ocsp_responses_hash")),
        sa.ForeignKeyConstraint(
            ["certificate_id"],
            ["certificates.id"],
            name=op.f("fk_ocsp_responses_certificate_id_certificates"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("certificate_id", "hash", name=op.f("pk_ocsp_responses")),
    )
    op.create_table(
        "revocation_requests",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("certificate_id", sa.Integer(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("comment", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        _created(),
        sa.Column("decided_by", sa.Text(), nullable=True),
        _time("decided_at", nullable=True),
        sa.Column("decision_reason", sa.Text(), nullable=False),
        sa.CheckConstraint(
            "status IN ('pending', 'accepted', 'refused')",
            name=op.f("ck_revocation_requests_status"),
        ),
        sa.ForeignKeyConstraint(
            ["certificate_id"],
            ["certificates.id"],
            name=op.f("fk_revocation_requests_certificate_id_certificates"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_revocation_requests")),
    )
    op.create_index(
        op.f("ix_revocation_requests_certificate_id"), "revocation_requests", ["certificate_id"]
    )
    op.create_index(
        "uq_revocation_requests_pending",
        "revocation_requests",
        ["certificate_id"],
        unique=True,
        postgresql_where=sa.text("status = 'pending'"),
    )


def downgrade() -> None:
    # Refused: CRL numbers would start again from 1, and clients would keep
    # the older lists they know.
    raise RuntimeError("published CRLs cannot be removed by a downgrade")
