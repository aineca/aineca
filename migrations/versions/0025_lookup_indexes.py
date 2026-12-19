# SPDX-License-Identifier: GPL-3.0-or-later
"""Indexes for what grows with use: OCSP, CRLs, the requests of a profile, expiry.

Revision ID: 0025
Revises: 0024
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0025"
down_revision: str | None = "0024"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the indexes."""
    op.create_index(
        op.f("ix_certificate_requests_profile_id"), "certificate_requests", ["profile_id"]
    )
    op.create_index(op.f("ix_certificates_serial"), "certificates", ["serial"])
    op.create_index(
        "ix_certificates_revoked",
        "certificates",
        ["authority_id", "revoked_at"],
        postgresql_where=sa.text("revoked_at IS NOT NULL"),
    )
    op.create_index(
        "ix_certificates_authority_id_not_after", "certificates", ["authority_id", "not_after"]
    )


def downgrade() -> None:
    """Drop them."""
    op.drop_index("ix_certificates_authority_id_not_after", table_name="certificates")
    op.drop_index("ix_certificates_revoked", table_name="certificates")
    op.drop_index(op.f("ix_certificates_serial"), table_name="certificates")
    op.drop_index(op.f("ix_certificate_requests_profile_id"), table_name="certificate_requests")
