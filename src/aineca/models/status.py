# SPDX-License-Identifier: GPL-3.0-or-later
"""What AINECA publishes about revocation: CRLs and OCSP responses (ADR 0033).

Only the signer writes here, except for a CRL made in a ceremony, which the web
application checks and imports. The web application serves what it finds.
"""

from __future__ import annotations

import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Integer,
    LargeBinary,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import DateTime

from aineca.models import Base
from aineca.models.pki import CertificateAuthority


class CRL(Base):
    """A certificate revocation list."""

    __tablename__ = "crls"
    __table_args__ = (UniqueConstraint("authority_id", "number"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    authority_id: Mapped[int] = mapped_column(
        ForeignKey("certificate_authorities.id", ondelete="CASCADE")
    )
    number: Mapped[int] = mapped_column(BigInteger)
    this_update: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    next_update: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    # How many certificates it revokes, and a digest of which ones and why:
    # the signer makes a new CRL as soon as it would differ.
    entries: Mapped[int] = mapped_column(Integer)
    entries_sha256: Mapped[bytes] = mapped_column(LargeBinary(32))
    # Made in a ceremony and imported, rather than by a signer.
    imported: Mapped[bool] = mapped_column(Boolean, default=False)
    crl: Mapped[bytes] = mapped_column(LargeBinary)  # DER
    fingerprint: Mapped[bytes] = mapped_column(LargeBinary(32))  # SHA-256
    created: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    authority: Mapped[CertificateAuthority] = relationship()

    @property
    def expired(self) -> bool:
        """Whether a newer one should have been published."""
        return self.next_update <= datetime.datetime.now(datetime.UTC)


class OCSPResponder(Base):
    """A certificate by which a CA lets a key sign OCSP responses for it."""

    __tablename__ = "ocsp_responders"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    authority_id: Mapped[int] = mapped_column(
        ForeignKey("certificate_authorities.id", ondelete="CASCADE"), index=True
    )
    public_key_sha256: Mapped[bytes] = mapped_column(LargeBinary(32))
    serial: Mapped[str] = mapped_column(Text)  # hexadecimal
    certificate: Mapped[bytes] = mapped_column(LargeBinary)  # DER
    not_before: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    not_after: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))


class OCSPResponse(Base):
    """The signed answer about a certificate, ready to send.

    There is one per hash algorithm that clients name the CA with: a response
    repeats the one of the request.
    """

    __tablename__ = "ocsp_responses"
    __table_args__ = (
        CheckConstraint("status IN ('good', 'revoked')", name="status"),
        CheckConstraint("hash IN ('sha1', 'sha256')", name="hash"),
    )

    certificate_id: Mapped[int] = mapped_column(
        ForeignKey("certificates.id", ondelete="CASCADE"), primary_key=True
    )
    hash: Mapped[str] = mapped_column(Text, primary_key=True)
    status: Mapped[str] = mapped_column(Text)
    this_update: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    next_update: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    response: Mapped[bytes] = mapped_column(LargeBinary)  # DER
