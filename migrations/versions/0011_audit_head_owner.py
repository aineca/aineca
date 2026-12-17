# SPDX-License-Identifier: GPL-3.0-or-later
"""The head of the audit chain moves only with the entries (ADR 0042).

The web tier and the signer lose the right to change the head themselves:
they lock it through a function, and a trigger moves it when an entry that
follows it is added. Both run with the rights of the tables' owner.

Revision ID: 0011
Revises: 0010
Create Date: 2026-12-17
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # SECURITY DEFINER with a fixed search_path, and every name qualified: a
    # caller cannot slip its own objects in.
    op.execute(
        """
        CREATE FUNCTION aineca_audit_lock_head(OUT seq bigint, OUT hash bytea)
        LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT h.seq, h.hash FROM public.audit_head h WHERE h.id = 1 FOR UPDATE
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION aineca_audit_advance_head() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
            head public.audit_head%ROWTYPE;
        BEGIN
            SELECT * INTO head FROM public.audit_head WHERE id = 1 FOR UPDATE;
            IF NEW.seq <> head.seq + 1 OR NEW.prev_hash <> head.hash THEN
                RAISE EXCEPTION 'audit entry % does not follow the head of the chain', NEW.seq
                    USING ERRCODE = 'integrity_constraint_violation';
            END IF;
            UPDATE public.audit_head SET seq = NEW.seq, hash = NEW.hash WHERE id = 1;
            RETURN NULL;
        END
        $$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION aineca_audit_lock_head() FROM PUBLIC")
    op.execute("REVOKE ALL ON FUNCTION aineca_audit_advance_head() FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER audit_entries_advance_head AFTER INSERT ON audit_entries "
        "FOR EACH ROW EXECUTE FUNCTION aineca_audit_advance_head()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER audit_entries_advance_head ON audit_entries")
    op.execute("DROP FUNCTION aineca_audit_advance_head()")
    op.execute("DROP FUNCTION aineca_audit_lock_head()")
