# SPDX-License-Identifier: GPL-3.0-or-later
"""Audit chain tables (ADR 0010, ADR 0026).

``audit_entries`` and ``audit_checkpoints`` are append-only: database
triggers refuse UPDATE, DELETE and TRUNCATE. ``audit_head`` is a single row
holding the last entry's number and hash; appending locks it, so entries get
consecutive numbers in commit order.
"""

from __future__ import annotations

import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import DateTime

from aineca.models import Base


class AuditEntry(Base):
    """One recorded action."""

    __tablename__ = "audit_entries"

    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    time: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    actor: Mapped[str] = mapped_column(Text)
    action: Mapped[str] = mapped_column(Text, index=True)
    outcome: Mapped[str] = mapped_column(Text)
    target: Mapped[str] = mapped_column(Text, index=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB)
    prev_hash: Mapped[bytes] = mapped_column(LargeBinary(32))
    hash: Mapped[bytes] = mapped_column(LargeBinary(32), unique=True)
    # For an entry imported from an offline key event log: the SHA-256 of the
    # original line, so that importing the same log twice adds nothing.
    imported_from: Mapped[bytes | None] = mapped_column(LargeBinary(32), unique=True)


class AuditHead(Base):
    """The last entry's number and hash (one row)."""

    __tablename__ = "audit_head"
    __table_args__ = (CheckConstraint("id = 1", name="single_row"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    seq: Mapped[int] = mapped_column(BigInteger)
    hash: Mapped[bytes] = mapped_column(LargeBinary(32))


class AuditCheckpoint(Base):
    """A signed statement fixing the chain up to one entry."""

    __tablename__ = "audit_checkpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    seq: Mapped[int] = mapped_column(BigInteger, ForeignKey("audit_entries.seq"), unique=True)
    entry_hash: Mapped[bytes] = mapped_column(LargeBinary(32))
    time: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    previous_statement_sha256: Mapped[bytes | None] = mapped_column(LargeBinary(32))
    key_store: Mapped[str] = mapped_column(Text)
    key_id: Mapped[str] = mapped_column(Text)
    algorithm: Mapped[str] = mapped_column(Text)
    mechanism: Mapped[str] = mapped_column(Text)
    public_key: Mapped[bytes] = mapped_column(LargeBinary)
    statement: Mapped[bytes] = mapped_column(LargeBinary)
    signature: Mapped[bytes] = mapped_column(LargeBinary)


class PersonalValue(Base):
    """A person's e-mail address, name or certificate name that an audit entry speaks of.

    The entry holds only :attr:`ref` and the HMAC-SHA256 of the value under
    :attr:`key`: the row may be erased (ADR 0019), and the entry then tells
    nothing of it, while the chain stays whole. As long as the row is there,
    the HMAC shows whether its value is the one recorded.
    """

    __tablename__ = "audit_personal_values"
    __table_args__ = (
        CheckConstraint("length(key) = 32", name="key_length"),
        CheckConstraint(
            "field IN ('display_name', 'email', 'subject', 'issuer', 'name', 'username', 'sender')",
            name="field",
        ),
    )

    ref: Mapped[str] = mapped_column(Text, primary_key=True)
    key: Mapped[bytes] = mapped_column(LargeBinary(32))
    # Which value: display_name, email, subject, issuer, name (of a token or
    # a key), username or sender (of the mail server), to answer a
    # request for one's data without reading every entry.
    field: Mapped[str] = mapped_column(Text)
    value: Mapped[str] = mapped_column(Text)
    # The account it belongs to, so that it can be found and erased with the
    # account's data: an account is not deleted while values point to it.
    # Without one (a certificate shown with an unknown code), erased by age.
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), index=True
    )
    created: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class AuditVerification(Base):
    """A verification of the whole chain, run by the job worker.

    One at a time: a second request while one waits or runs gets that one.
    What it found is kept here, not in the queue, which whoever writes to
    Valkey could change.
    """

    __tablename__ = "audit_verifications"
    __table_args__ = (
        CheckConstraint(
            "outcome IS NULL OR outcome IN ('ok', 'problems', 'stopped')", name="outcome"
        ),
        CheckConstraint("(outcome IS NULL) = (finished_at IS NULL)", name="finished"),
        # At most one waiting or running.
        Index(
            "uq_audit_verifications_waiting",
            text("(finished_at IS NULL)"),
            unique=True,
            postgresql_where=text("finished_at IS NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    requested_by: Mapped[str] = mapped_column(Text)
    requested_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    started_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))
    # ok, problems, or stopped: the worker stopped or lost the job.
    outcome: Mapped[str | None] = mapped_column(Text)
    entries: Mapped[int | None] = mapped_column(BigInteger)
    checkpoints: Mapped[int | None] = mapped_column(BigInteger)
    signed_up_to: Mapped[int | None] = mapped_column(BigInteger)
    key_fingerprints: Mapped[list[str] | None] = mapped_column(JSONB)
    # The first problems found ({"kind", "seq", "message"}), and how many in all.
    problems: Mapped[list[dict[str, Any]] | None] = mapped_column(JSONB)
    problems_total: Mapped[int | None] = mapped_column(BigInteger)

    @property
    def ok(self) -> bool:
        """Whether the chain verified."""
        return self.outcome == "ok"
