# SPDX-License-Identifier: GPL-3.0-or-later
"""Certificate requests, certificates, and who may ask for what (ADR 0030)."""

from __future__ import annotations

import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKey,
    Integer,
    LargeBinary,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import DateTime

from aineca.models import Base
from aineca.models.auth import User
from aineca.models.pki import CertificateAuthority, Profile, ProfileVersion

STATUSES = ("pending", "approved", "issued", "rejected", "cancelled", "failed")


def _created() -> Mapped[datetime.datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now())


class SubscriberProfile(Base):
    """A profile that a subscriber may ask certificates under."""

    __tablename__ = "subscriber_profiles"

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    profile_id: Mapped[int] = mapped_column(ForeignKey("profiles.id"), primary_key=True, index=True)
    created: Mapped[datetime.datetime] = _created()


class SignerKey(Base):
    """A key that a signer said it serves, when it last started.

    It only tells the web application which signer to ask; the signer checks
    the key itself.
    """

    __tablename__ = "signer_keys"

    public_key_sha256: Mapped[bytes] = mapped_column(LargeBinary(32), primary_key=True)
    key_store: Mapped[str] = mapped_column(Text, primary_key=True)
    key_id: Mapped[str] = mapped_column(Text)
    registered: Mapped[datetime.datetime] = _created()


class CertificateRequest(Base):
    """A certificate request, and what was decided about it."""

    __tablename__ = "certificate_requests"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'approved', 'issued', 'rejected', 'cancelled', 'failed')",
            name="status",
        ),
        CheckConstraint(
            "status NOT IN ('approved', 'issued') OR (decided_by_id IS NOT NULL "
            "AND profile_version_id IS NOT NULL AND authority_id IS NOT NULL)",
            name="decision",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    requester_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    profile_id: Mapped[int] = mapped_column(ForeignKey("profiles.id"))
    csr: Mapped[bytes] = mapped_column(LargeBinary)  # DER
    # Alternative names typed besides those in the CSR.
    names: Mapped[dict[str, list[str]]] = mapped_column(JSONB, default=dict)
    # What the certificate will say: aineca.profiles.identity.Identity.content().
    identity: Mapped[dict[str, Any]] = mapped_column(JSONB)
    key_type: Mapped[str] = mapped_column(Text)
    public_key_sha256: Mapped[bytes] = mapped_column(LargeBinary(32), index=True)
    days: Mapped[int] = mapped_column(Integer)
    comment: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(Text, default="pending", index=True)
    created: Mapped[datetime.datetime] = _created()
    # The decision: who, when, why, and the exact version and CA approved.
    decided_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    decided_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))
    decision_reason: Mapped[str] = mapped_column(Text, default="")
    self_approved: Mapped[bool] = mapped_column(Boolean, default=False)
    profile_version_id: Mapped[int | None] = mapped_column(ForeignKey("profile_versions.id"))
    authority_id: Mapped[int | None] = mapped_column(ForeignKey("certificate_authorities.id"))
    # Why the signer did not issue.
    failure: Mapped[str] = mapped_column(Text, default="")

    requester: Mapped[User] = relationship(foreign_keys=[requester_id])
    decided_by: Mapped[User | None] = relationship(foreign_keys=[decided_by_id])
    profile: Mapped[Profile] = relationship()
    profile_version: Mapped[ProfileVersion | None] = relationship()
    authority: Mapped[CertificateAuthority | None] = relationship()
    certificate: Mapped[Certificate | None] = relationship(
        back_populates="request", viewonly=True, uselist=False
    )


class Certificate(Base):
    """An end-entity certificate. Only its revocation can be added later."""

    __tablename__ = "certificates"
    __table_args__ = (UniqueConstraint("authority_id", "serial"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("certificate_requests.id"), unique=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    authority_id: Mapped[int] = mapped_column(ForeignKey("certificate_authorities.id"))
    profile_version_id: Mapped[int] = mapped_column(ForeignKey("profile_versions.id"))
    serial: Mapped[str] = mapped_column(Text)  # hexadecimal
    subject: Mapped[str] = mapped_column(Text)
    fingerprint: Mapped[bytes] = mapped_column(LargeBinary(32), unique=True)  # SHA-256
    certificate: Mapped[bytes] = mapped_column(LargeBinary)  # DER
    not_before: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    not_after: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    created: Mapped[datetime.datetime] = _created()
    revoked_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))
    revocation_reason: Mapped[str | None] = mapped_column(Text)
    revoked_by: Mapped[str | None] = mapped_column(Text)

    request: Mapped[CertificateRequest] = relationship()
    owner: Mapped[User] = relationship()
    authority: Mapped[CertificateAuthority] = relationship()
    profile_version: Mapped[ProfileVersion] = relationship()

    @property
    def state(self) -> str:
        """``revoked``, ``expired`` or ``valid``."""
        if self.revoked_at is not None:
            return "revoked"
        if self.not_after <= datetime.datetime.now(datetime.UTC):
            return "expired"
        return "valid"
