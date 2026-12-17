# SPDX-License-Identifier: GPL-3.0-or-later
"""The subscribers' keys reported as compromised, read by the signer too.

The keys of the certificates revoked already for a key compromise are listed.
A revoked certificate's reason may still become a key compromise (RFC 5280,
5.3.1), and nothing else of it changes.

Revision ID: 0017
Revises: 0016
Create Date: 2026-12-18
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0017"
down_revision: str | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


# What issued certificates allow, before and after this revision.
GUARD = """
CREATE OR REPLACE FUNCTION aineca_certificate_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    revocation text[] := ARRAY['revoked_at', 'revocation_reason', 'revoked_by'];
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.revoked_at IS NULL
       AND to_jsonb(NEW) - revocation = to_jsonb(OLD) - revocation THEN
        RETURN NEW;
    END IF;{compromise}
    RAISE EXCEPTION 'issued certificates cannot be changed (%)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END
$$
"""
COMPROMISE = """
    IF TG_OP = 'UPDATE' AND OLD.revoked_at IS NOT NULL
       AND OLD.revocation_reason IS DISTINCT FROM 'key_compromise'
       AND NEW.revocation_reason = 'key_compromise'
       AND to_jsonb(NEW) - 'revocation_reason' = to_jsonb(OLD) - 'revocation_reason' THEN
        RETURN NEW;
    END IF;"""


def upgrade() -> None:
    op.create_table(
        "compromised_keys",
        sa.Column("public_key_sha256", sa.LargeBinary(length=32), nullable=False),
        sa.Column("certificate_id", sa.Integer(), nullable=True),
        sa.Column("reported_by", sa.Text(), nullable=False),
        sa.Column(
            "at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["certificate_id"],
            ["certificates.id"],
            name=op.f("fk_compromised_keys_certificate_id_certificates"),
        ),
        sa.PrimaryKeyConstraint("public_key_sha256", name=op.f("pk_compromised_keys")),
    )
    op.execute(
        "INSERT INTO compromised_keys (public_key_sha256, certificate_id, reported_by, at) "
        "SELECT DISTINCT ON (r.public_key_sha256) r.public_key_sha256, c.id, "
        "coalesce(c.revoked_by, ''), "
        "c.revoked_at FROM certificates c JOIN certificate_requests r ON r.id = c.request_id "
        "WHERE c.revocation_reason = 'key_compromise' "
        "ORDER BY r.public_key_sha256, c.revoked_at"
    )
    op.execute(GUARD.format(compromise=COMPROMISE))


def downgrade() -> None:
    op.execute(GUARD.format(compromise=""))
    op.drop_table("compromised_keys")
