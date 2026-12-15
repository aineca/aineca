# SPDX-License-Identifier: GPL-3.0-or-later
"""Subscribers, certificate requests, certificates and the signers' keys.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-15
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _created(name: str = "created") -> sa.Column[sa.DateTime]:
    return sa.Column(
        name, sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


def _foreign(table: str, column: str, target: str, **kwargs: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [column], [f"{target}.id"], name=op.f(f"fk_{table}_{column}_{target}"), **kwargs
    )


def _roles(*names: str) -> None:
    listed = ", ".join(f"'{name}'" for name in names)
    op.drop_constraint(op.f("ck_user_roles_role"), "user_roles", type_="check")
    op.create_check_constraint(op.f("ck_user_roles_role"), "user_roles", f"role IN ({listed})")


def upgrade() -> None:
    _roles("admin", "ca", "ra", "auditor", "subscriber")
    op.create_table(
        "subscriber_profiles",
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("profile_id", sa.Integer(), nullable=False),
        _created(),
        _foreign("subscriber_profiles", "user_id", "users", ondelete="CASCADE"),
        _foreign("subscriber_profiles", "profile_id", "profiles"),
        sa.PrimaryKeyConstraint("user_id", "profile_id", name=op.f("pk_subscriber_profiles")),
    )
    op.create_index(
        op.f("ix_subscriber_profiles_profile_id"), "subscriber_profiles", ["profile_id"]
    )
    op.create_table(
        "signer_keys",
        sa.Column("public_key_sha256", sa.LargeBinary(32), nullable=False),
        sa.Column("key_store", sa.Text(), nullable=False),
        sa.Column("key_id", sa.Text(), nullable=False),
        _created("registered"),
        sa.PrimaryKeyConstraint("public_key_sha256", "key_store", name=op.f("pk_signer_keys")),
    )
    op.create_table(
        "certificate_requests",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("requester_id", sa.Integer(), nullable=False),
        sa.Column("profile_id", sa.Integer(), nullable=False),
        sa.Column("csr", sa.LargeBinary(), nullable=False),
        sa.Column("names", postgresql.JSONB(), nullable=False),
        sa.Column("identity", postgresql.JSONB(), nullable=False),
        sa.Column("key_type", sa.Text(), nullable=False),
        sa.Column("public_key_sha256", sa.LargeBinary(32), nullable=False),
        sa.Column("days", sa.Integer(), nullable=False),
        sa.Column("comment", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        _created(),
        sa.Column("decided_by_id", sa.Integer(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_reason", sa.Text(), nullable=False),
        sa.Column("self_approved", sa.Boolean(), nullable=False),
        sa.Column("profile_version_id", sa.Integer(), nullable=True),
        sa.Column("authority_id", sa.Integer(), nullable=True),
        sa.Column("failure", sa.Text(), nullable=False),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'issued', 'rejected', 'cancelled', 'failed')",
            name=op.f("ck_certificate_requests_status"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('approved', 'issued') OR (decided_by_id IS NOT NULL "
            "AND profile_version_id IS NOT NULL AND authority_id IS NOT NULL)",
            name=op.f("ck_certificate_requests_decision"),
        ),
        _foreign("certificate_requests", "requester_id", "users"),
        _foreign("certificate_requests", "profile_id", "profiles"),
        _foreign("certificate_requests", "decided_by_id", "users"),
        _foreign("certificate_requests", "profile_version_id", "profile_versions"),
        _foreign("certificate_requests", "authority_id", "certificate_authorities"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_certificate_requests")),
    )
    for column in ("requester_id", "public_key_sha256", "status"):
        op.create_index(op.f(f"ix_certificate_requests_{column}"), "certificate_requests", [column])
    op.create_table(
        "certificates",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("request_id", sa.Integer(), nullable=False),
        sa.Column("owner_id", sa.Integer(), nullable=False),
        sa.Column("authority_id", sa.Integer(), nullable=False),
        sa.Column("profile_version_id", sa.Integer(), nullable=False),
        sa.Column("serial", sa.Text(), nullable=False),
        sa.Column("subject", sa.Text(), nullable=False),
        sa.Column("fingerprint", sa.LargeBinary(32), nullable=False),
        sa.Column("certificate", sa.LargeBinary(), nullable=False),
        sa.Column("not_before", sa.DateTime(timezone=True), nullable=False),
        sa.Column("not_after", sa.DateTime(timezone=True), nullable=False),
        _created(),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revocation_reason", sa.Text(), nullable=True),
        sa.Column("revoked_by", sa.Text(), nullable=True),
        _foreign("certificates", "request_id", "certificate_requests"),
        _foreign("certificates", "owner_id", "users"),
        _foreign("certificates", "authority_id", "certificate_authorities"),
        _foreign("certificates", "profile_version_id", "profile_versions"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_certificates")),
        sa.UniqueConstraint("request_id", name=op.f("uq_certificates_request_id")),
        sa.UniqueConstraint("authority_id", "serial", name=op.f("uq_certificates_authority_id")),
        sa.UniqueConstraint("fingerprint", name=op.f("uq_certificates_fingerprint")),
    )
    op.create_index(op.f("ix_certificates_owner_id"), "certificates", ["owner_id"])
    # An issued certificate exists for good: the only change is its
    # revocation, once. CRLs and OCSP answers will rest on this.
    op.execute(
        """
        CREATE FUNCTION aineca_certificate_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            revocation text[] := ARRAY['revoked_at', 'revocation_reason', 'revoked_by'];
        BEGIN
            IF TG_OP = 'UPDATE' AND OLD.revoked_at IS NULL
               AND to_jsonb(NEW) - revocation = to_jsonb(OLD) - revocation THEN
                RETURN NEW;
            END IF;
            RAISE EXCEPTION 'issued certificates cannot be changed (%)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER certificates_guard BEFORE UPDATE OR DELETE ON certificates "
        "FOR EACH ROW EXECUTE FUNCTION aineca_certificate_guard()"
    )
    op.execute(
        "CREATE TRIGGER certificates_no_truncate BEFORE TRUNCATE ON certificates "
        "FOR EACH STATEMENT EXECUTE FUNCTION aineca_certificate_guard()"
    )


def downgrade() -> None:
    # Refused: going back would lose which certificates exist and are revoked.
    raise RuntimeError("issued certificates cannot be removed by a downgrade")
