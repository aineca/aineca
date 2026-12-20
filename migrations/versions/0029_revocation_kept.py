# SPDX-License-Identifier: GPL-3.0-or-later
"""A CA's revocation and its last CRL, kept by the database itself (A2-H1, A2-H2).

A revoked CA stays revoked: its date stays, a reason for its key stays, and
once its own issuer lists it, it stays listed there. Nothing else of it
changes, and it is never deleted. A CA's key is never that of another CA
added after this revision: the CAs that older releases imported twice keep
their rows. The CRL with the highest number stays while its CA does, and no
CRL is ever changed.

Revision ID: 0029
Revises: 0028
Create Date: 2026-12-20
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0029"
down_revision: str | None = "0028"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CA_GUARD = """
CREATE FUNCTION aineca_ca_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    revocation text[] := ARRAY['name', 'revocation_reason', 'revoked_through_id'];
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.revoked_at IS NOT NULL THEN
            RAISE EXCEPTION 'a revoked CA is kept' USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN OLD;
    END IF;
    IF TG_OP = 'INSERT' OR NEW.public_key_sha256 IS DISTINCT FROM OLD.public_key_sha256 THEN
        IF TG_OP = 'UPDATE' THEN
            RAISE EXCEPTION 'a CA keeps its key' USING ERRCODE = 'insufficient_privilege';
        END IF;
        -- Two CAs added at once with one key: the second waits for the first.
        PERFORM pg_advisory_xact_lock(hashtextextended(encode(NEW.public_key_sha256, 'hex'), 29));
        IF EXISTS (SELECT 1 FROM certificate_authorities
                   WHERE public_key_sha256 = NEW.public_key_sha256) THEN
            RAISE EXCEPTION 'another CA has this key' USING ERRCODE = 'unique_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.revoked_at IS NULL THEN
        RETURN NEW;
    END IF;
    IF NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
       OR NEW.revocation_reason IS NULL
       OR (OLD.revocation_reason IN ('key_compromise', 'ca_compromise')
           AND NEW.revocation_reason IS DISTINCT FROM OLD.revocation_reason)
       OR (OLD.revoked_through_id IS NULL AND NEW.revoked_through_id IS NOT NULL)
       OR (NEW.revoked_through_id IS NOT NULL
           AND NEW.revoked_through_id IS DISTINCT FROM OLD.revoked_through_id)
       OR to_jsonb(NEW) - revocation <> to_jsonb(OLD) - revocation THEN
        RAISE EXCEPTION 'a revoked CA stays revoked' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER aineca_ca_guard
    BEFORE INSERT OR UPDATE OR DELETE ON certificate_authorities
    FOR EACH ROW EXECUTE FUNCTION aineca_ca_guard();
"""

CRL_GUARD = """
CREATE FUNCTION aineca_crl_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'a CRL is never changed' USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- Deleted with its CA, or replaced by one with a higher number.
    IF EXISTS (SELECT 1 FROM certificate_authorities WHERE id = OLD.authority_id)
       AND NOT EXISTS (SELECT 1 FROM crls
                       WHERE authority_id = OLD.authority_id AND number > OLD.number) THEN
        RAISE EXCEPTION 'a CA''s last CRL is kept' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END
$$;
CREATE TRIGGER aineca_crl_guard
    BEFORE UPDATE OR DELETE ON crls
    FOR EACH ROW EXECUTE FUNCTION aineca_crl_guard();
"""


def upgrade() -> None:
    """Add the two guards."""
    op.execute(CA_GUARD)
    op.execute(CRL_GUARD)


def downgrade() -> None:
    """Take them away."""
    op.execute("DROP TRIGGER aineca_crl_guard ON crls")
    op.execute("DROP FUNCTION aineca_crl_guard()")
    op.execute("DROP TRIGGER aineca_ca_guard ON certificate_authorities")
    op.execute("DROP FUNCTION aineca_ca_guard()")
