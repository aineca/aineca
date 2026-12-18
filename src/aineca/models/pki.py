# SPDX-License-Identifier: GPL-3.0-or-later
"""Certification authorities and certificate profiles (ADR 0029).

Only certificates are here: a CA's private key stays in a key store, which
the signer alone opens. Profile versions are never changed nor deleted; the
database refuses it.
"""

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

from aineca.cryptofloor import KeyAlgorithm, hierarchy
from aineca.models import Base

_NAME_CHECK = "name ~ '^[a-z0-9][a-z0-9._-]{0,63}$'"


class CertificateAuthority(Base):
    """A root or subordinate CA, known by its certificate."""

    __tablename__ = "certificate_authorities"
    __table_args__ = (CheckConstraint(_NAME_CHECK, name="name"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(Text, unique=True)
    # None for a root.
    parent_id: Mapped[int | None] = mapped_column(
        ForeignKey("certificate_authorities.id"), index=True
    )
    certificate: Mapped[bytes] = mapped_column(LargeBinary)  # DER
    fingerprint: Mapped[bytes] = mapped_column(LargeBinary(32), unique=True)  # SHA-256
    # SHA-256 of the SubjectPublicKeyInfo: what the signer finds the key by.
    # One CA per key: its certificates come and go, the key stays.
    public_key_sha256: Mapped[bytes] = mapped_column(LargeBinary(32), index=True)
    subject: Mapped[str] = mapped_column(Text)
    serial: Mapped[str] = mapped_column(Text)  # hexadecimal
    algorithm: Mapped[str] = mapped_column(Text)
    path_length: Mapped[int | None] = mapped_column(Integer)
    not_before: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    not_after: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    created: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    # Revoked by its issuer. It never issues again.
    revoked_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))
    revocation_reason: Mapped[str | None] = mapped_column(Text)
    # Revoked by the imported CRL of this issuer: only the certificates that
    # issuer gave it are listed. None when two CA administrators revoked it
    # (ADR 0040), or before this was kept.
    revoked_through_id: Mapped[int | None] = mapped_column(
        ForeignKey("certificate_authorities.id", ondelete="RESTRICT")
    )

    parent: Mapped[CertificateAuthority | None] = relationship(
        remote_side="CertificateAuthority.id", foreign_keys=[parent_id]
    )

    @property
    def hierarchy(self) -> str:
        """``classical`` or ``ml-dsa`` (ADR 0002)."""
        return hierarchy(KeyAlgorithm(self.algorithm))

    @property
    def is_root(self) -> bool:
        """Whether the certificate is self-signed."""
        return self.parent_id is None

    @property
    def expired(self) -> bool:
        """Whether the certificate is past its validity."""
        return self.not_after <= datetime.datetime.now(datetime.UTC)

    @property
    def distrusted(self) -> bool:
        """Whether it, or a CA above it, is revoked."""
        ca: CertificateAuthority | None = self
        while ca is not None:
            if ca.revoked_at is not None:
                return True
            ca = ca.parent
        return False


class EarlierCACertificate(Base):
    """A certificate a CA had before an update, for the same key.

    It stays valid until it expires: revoking the CA lists it too, in the
    CRL of the CA that issued it.
    """

    __tablename__ = "earlier_ca_certificates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    authority_id: Mapped[int] = mapped_column(
        ForeignKey("certificate_authorities.id", ondelete="CASCADE"), index=True
    )
    # None for a root's own certificate.
    issuer_id: Mapped[int | None] = mapped_column(
        ForeignKey("certificate_authorities.id"), index=True
    )
    certificate: Mapped[bytes] = mapped_column(LargeBinary)  # DER
    fingerprint: Mapped[bytes] = mapped_column(LargeBinary(32), unique=True)  # SHA-256
    serial: Mapped[str] = mapped_column(Text)  # hexadecimal
    not_after: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    replaced: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class ProfileVersion(Base):
    """What a profile said from one change to the next."""

    __tablename__ = "profile_versions"
    __table_args__ = (UniqueConstraint("profile_id", "number"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_id: Mapped[int] = mapped_column(ForeignKey("profiles.id"))
    number: Mapped[int] = mapped_column(Integer)
    # As made by ProfileSpec.content in aineca.profiles.
    content: Mapped[dict[str, Any]] = mapped_column(JSONB)
    author: Mapped[str] = mapped_column(Text)
    created: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class CAProfileVersion(Base):
    """What a CA certificate profile said from one change to the next."""

    __tablename__ = "ca_profile_versions"
    __table_args__ = (UniqueConstraint("profile_id", "number"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_id: Mapped[int] = mapped_column(ForeignKey("ca_profiles.id"))
    number: Mapped[int] = mapped_column(Integer)
    # As made by CASpec.content in aineca.profiles.ca.
    content: Mapped[dict[str, Any]] = mapped_column(JSONB)
    author: Mapped[str] = mapped_column(Text)
    created: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class CAProfile(Base):
    """A profile for the certificates of CAs, used in key ceremonies (ADR 0032)."""

    __tablename__ = "ca_profiles"
    __table_args__ = (CheckConstraint(_NAME_CHECK, name="name"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(Text, unique=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    # The number of the version in force, always the last one.
    version: Mapped[int] = mapped_column(Integer, default=1)
    created: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    versions: Mapped[list[CAProfileVersion]] = relationship(
        order_by=CAProfileVersion.number.desc(), viewonly=True
    )
    current: Mapped[CAProfileVersion] = relationship(
        primaryjoin="and_(CAProfile.id == CAProfileVersion.profile_id, "
        "CAProfile.version == CAProfileVersion.number)",
        viewonly=True,
        uselist=False,
        lazy="selectin",
    )


class Profile(Base):
    """A certificate profile: a name, and versions of its content."""

    __tablename__ = "profiles"
    __table_args__ = (
        CheckConstraint(_NAME_CHECK, name="name"),
        CheckConstraint("approvals >= 1", name="approvals"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(Text, unique=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    # The number of the version in force, always the last one.
    version: Mapped[int] = mapped_column(Integer, default=1)
    # How many registration officers approve a request. Like who they are, it
    # is not part of the versions: it says who decides, not what is issued.
    approvals: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    # Whether people who register by themselves may use it. Registration
    # officers decide; like the above, it is not part of the versions.
    self_registration: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    # Whether an officer may approve their own requests under it, when one
    # approval is enough and administrators allow it. Its officers decide; it
    # is not part of the versions either, which kept it before as history.
    self_approval: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    created: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    versions: Mapped[list[ProfileVersion]] = relationship(
        order_by=ProfileVersion.number.desc(), viewonly=True
    )
    current: Mapped[ProfileVersion] = relationship(
        primaryjoin="and_(Profile.id == ProfileVersion.profile_id, "
        "Profile.version == ProfileVersion.number)",
        viewonly=True,
        uselist=False,
        lazy="selectin",
    )
