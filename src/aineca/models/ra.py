# SPDX-License-Identifier: GPL-3.0-or-later
"""Certificate requests, certificates, and who may ask and decide."""

from __future__ import annotations

import datetime
import hashlib
import json
from typing import Any, Final

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    Text,
    UniqueConstraint,
    func,
    text,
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


class ProfileOfficer(Base):
    """A registration officer attached to one profile."""

    __tablename__ = "profile_officers"

    profile_id: Mapped[int] = mapped_column(ForeignKey("profiles.id"), primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    created: Mapped[datetime.datetime] = _created()


class OfficerEverywhere(Base):
    """A registration officer attached to every profile, later ones included."""

    __tablename__ = "officers_everywhere"

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    created: Mapped[datetime.datetime] = _created()


class RequestOfficer(Base):
    """An officer who may decide on a request: one attached when it was filed."""

    __tablename__ = "request_officers"

    request_id: Mapped[int] = mapped_column(ForeignKey("certificate_requests.id"), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True, index=True)


class RequestApproval(Base):
    """One officer's approval of a request.

    When the signer refuses a request, approvals start again in a new round.
    """

    __tablename__ = "request_approvals"

    request_id: Mapped[int] = mapped_column(ForeignKey("certificate_requests.id"), primary_key=True)
    round: Mapped[int] = mapped_column(Integer, primary_key=True)
    officer_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    note: Mapped[str] = mapped_column(Text, default="")
    created: Mapped[datetime.datetime] = _created()

    officer: Mapped[User] = relationship()


class RequestMessage(Base):
    """A message between a request's author and the registration authority (ADR 0045).

    Plain text, deleted 30 days after the request is issued, rejected or
    withdrawn. The audit chain holds an HMAC of the text under ``mac_key``,
    which goes with the message: once it is deleted, the digest tells nothing.
    """

    __tablename__ = "request_messages"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    request_id: Mapped[int] = mapped_column(
        ForeignKey("certificate_requests.id", ondelete="CASCADE"), index=True
    )
    author_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    body: Mapped[str] = mapped_column(Text)
    mac_key: Mapped[bytes] = mapped_column(LargeBinary(32))
    created: Mapped[datetime.datetime] = _created()

    author: Mapped[User | None] = relationship()
    request: Mapped[CertificateRequest] = relationship()


class SignerKey(Base):
    """A key that a signer said it serves, and when it last said so (every few minutes).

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
    profile_id: Mapped[int] = mapped_column(ForeignKey("profiles.id"), index=True)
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
    # How many officers approve it, as the profile said when it was filed.
    approvals_required: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    round: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    # The decision: who, last, when, why, and the exact version and CA approved.
    decided_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    decided_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))
    decision_reason: Mapped[str] = mapped_column(Text, default="")
    self_approved: Mapped[bool] = mapped_column(Boolean, default=False)
    profile_version_id: Mapped[int | None] = mapped_column(ForeignKey("profile_versions.id"))
    authority_id: Mapped[int | None] = mapped_column(ForeignKey("certificate_authorities.id"))
    # Why the signer did not issue.
    failure: Mapped[str] = mapped_column(Text, default="")
    # When it was rejected or withdrawn; an issued one closes with its certificate.
    closed_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))

    requester: Mapped[User] = relationship(foreign_keys=[requester_id])
    decided_by: Mapped[User | None] = relationship(foreign_keys=[decided_by_id])
    profile: Mapped[Profile] = relationship()
    profile_version: Mapped[ProfileVersion | None] = relationship()
    authority: Mapped[CertificateAuthority | None] = relationship()
    certificate: Mapped[Certificate | None] = relationship(
        back_populates="request", viewonly=True, uselist=False
    )
    # Those of the current round, the first one first.
    approvals: Mapped[list[RequestApproval]] = relationship(
        primaryjoin="and_(CertificateRequest.id == RequestApproval.request_id, "
        "CertificateRequest.round == RequestApproval.round)",
        order_by="RequestApproval.created",
        viewonly=True,
    )

    def decision_sha256(self) -> str:
        """What an officer approves, as one hash: the request and how it is issued.

        Each approval's audit entry keeps it, and the signer compares it with
        the request it is asked to issue, so that an approval cannot be moved
        to other content, another CA or a lower count of approvals.

        Returns:
            The SHA-256, in hexadecimal.
        """
        decision = {
            "request": self.id,
            "requester": self.requester_id,
            "profile": self.profile_id,
            "csr_sha256": hashlib.sha256(self.csr).hexdigest(),
            "names": self.names,
            "identity": self.identity,
            "key_type": self.key_type,
            "days": self.days,
            "approvals_required": self.approvals_required,
            "profile_version": self.profile_version_id,
            "authority": self.authority_id,
        }
        canonical = json.dumps(decision, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()

    @property
    def version(self) -> ProfileVersion:
        """The profile version that applies.

        The first approval settles it, so that all of them are for the same
        certificate. Before that, it is the version in force.
        """
        if self.status == "failed" or self.profile_version is None:
            return self.profile.current
        return self.profile_version


class RevocationRequest(Base):
    """A subscriber's request to revoke a certificate of theirs."""

    __tablename__ = "revocation_requests"
    __table_args__ = (
        CheckConstraint("status IN ('pending', 'accepted', 'refused')", name="status"),
        # One at a time.
        Index(
            "uq_revocation_requests_pending",
            "certificate_id",
            unique=True,
            postgresql_where=text("status = 'pending'"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    certificate_id: Mapped[int] = mapped_column(ForeignKey("certificates.id"), index=True)
    reason: Mapped[str] = mapped_column(Text)
    comment: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(Text, default="pending")
    created: Mapped[datetime.datetime] = _created()
    decided_by: Mapped[str | None] = mapped_column(Text)
    decided_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))
    # Why it was refused; the subscriber reads it.
    decision_reason: Mapped[str] = mapped_column(Text, default="")

    certificate: Mapped[Certificate] = relationship()


class Certificate(Base):
    """An end-entity certificate. Only its revocation can be added later."""

    __tablename__ = "certificates"
    __table_args__ = (
        UniqueConstraint("authority_id", "serial"),
        # What a CA's CRL lists, and how many of its certificates are valid.
        Index(
            "ix_certificates_revoked",
            "authority_id",
            "revoked_at",
            postgresql_where=text("revoked_at IS NOT NULL"),
        ),
        Index("ix_certificates_authority_id_not_after", "authority_id", "not_after"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("certificate_requests.id"), unique=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    authority_id: Mapped[int] = mapped_column(ForeignKey("certificate_authorities.id"))
    profile_version_id: Mapped[int] = mapped_column(ForeignKey("profile_versions.id"))
    # Hexadecimal; OCSP finds a certificate by it before knowing its CA.
    serial: Mapped[str] = mapped_column(Text, index=True)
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
    # To revoke it, the newest first.
    revocation_requests: Mapped[list[RevocationRequest]] = relationship(
        order_by=RevocationRequest.id.desc(), viewonly=True
    )

    @property
    def state(self) -> str:
        """``revoked``, ``expired`` or ``valid``."""
        if self.revoked_at is not None:
            return "revoked"
        if self.not_after <= datetime.datetime.now(datetime.UTC):
            return "expired"
        return "valid"

    @property
    def ca_revoked(self) -> bool:
        """Whether the CA that issued it, or one above, is revoked: nobody should trust it."""
        return self.authority.distrusted


class CompromisedKey(Base):
    """A subscriber's key reported as compromised: nothing is signed for it again.

    Kept as written: the web application adds to the list, and the signer
    reads it before it signs.
    """

    __tablename__ = "compromised_keys"

    # SHA-256 of the key's SubjectPublicKeyInfo, as in the requests.
    public_key_sha256: Mapped[bytes] = mapped_column(LargeBinary(32), primary_key=True)
    # The certificate whose revocation reported it, if any.
    certificate_id: Mapped[int | None] = mapped_column(ForeignKey("certificates.id"))
    reported_by: Mapped[str] = mapped_column(Text)
    at: Mapped[datetime.datetime] = _created()


# The first bytes of the lock numbers of keys, apart from other advisory locks.
_KEY_LOCK_PREFIX: Final = b"KC"


def key_lock(public_key_sha256: bytes) -> int:
    """The transaction lock that the listing of a key and the signer share.

    Listing a key waits for a certificate of the key being signed, which is
    then among the key's other certificates; the signer waits for a listing.

    Args:
        public_key_sha256: The key's digest.

    Returns:
        The lock's number, for ``pg_advisory_xact_lock``.
    """
    return int.from_bytes(_KEY_LOCK_PREFIX + public_key_sha256[:6], "big", signed=True)


class Proposal(Base):
    """An action one account proposes and a CA administrator approves (ADR 0040).

    Revoking a CA, giving a CA another issuer, or opening or widening a
    profile's exception to the floor, proposed by a CA administrator; giving
    an account the CA administrator role, or resetting a CA administrator,
    proposed by an administrator. Nothing changes until a second CA
    administrator approves; only the one who proposed may withdraw it. A
    change to the profile meanwhile ends it.
    """

    __tablename__ = "proposals"
    __table_args__ = (
        CheckConstraint(
            "kind IN ('ca.revoke', 'ca.update', 'profile.exception', 'user.ca', 'user.reset')",
            name="kind",
        ),
        CheckConstraint("status IN ('open', 'done', 'withdrawn', 'ended')", name="status"),
        CheckConstraint(
            "(kind IN ('ca.revoke', 'ca.update', 'profile.exception') AND user_id IS NULL "
            "AND ((kind = 'ca.revoke' AND authority_id IS NOT NULL AND profile_id IS NULL "
            "AND reason <> '') OR (kind = 'ca.update' AND authority_id IS NOT NULL "
            "AND profile_id IS NULL AND content IS NOT NULL AND content_sha256 IS NOT NULL) "
            "OR (kind = 'profile.exception' AND profile_id IS NOT NULL "
            "AND authority_id IS NULL AND base_version IS NOT NULL AND content IS NOT NULL "
            "AND content_sha256 IS NOT NULL))) "
            "OR (kind = 'user.ca' AND user_id IS NOT NULL AND authority_id IS NULL "
            "AND profile_id IS NULL) "
            "OR (kind = 'user.reset' AND user_id IS NOT NULL AND authority_id IS NULL "
            "AND profile_id IS NULL AND content_sha256 IS NOT NULL)",
            name="what",
        ),
        CheckConstraint("(status = 'done') = (decided_by_id IS NOT NULL)", name="decided"),
        # One open proposal at a time of each kind for a CA, and one for a profile.
        Index(
            "uq_proposals_open_authority",
            "authority_id",
            "kind",
            unique=True,
            postgresql_where=text("status = 'open' AND authority_id IS NOT NULL"),
        ),
        Index(
            "uq_proposals_open_profile",
            "profile_id",
            unique=True,
            postgresql_where=text("status = 'open' AND profile_id IS NOT NULL"),
        ),
        # And one of each kind for an account.
        Index(
            "uq_proposals_open_user",
            "user_id",
            "kind",
            unique=True,
            postgresql_where=text("status = 'open' AND user_id IS NOT NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(Text)
    authority_id: Mapped[int | None] = mapped_column(
        ForeignKey("certificate_authorities.id", ondelete="CASCADE")
    )
    profile_id: Mapped[int | None] = mapped_column(ForeignKey("profiles.id", ondelete="CASCADE"))
    # For an account: the one to make a CA administrator, or to reset.
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    # For a profile: the version it starts from, and the whole content proposed
    # (the same as that version's to approve its exception as it is).
    base_version: Mapped[int | None] = mapped_column(Integer)
    content: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    content_sha256: Mapped[bytes | None] = mapped_column(LargeBinary(32))
    # For a CA's new certificate: its DER, in base64, and its SHA-256.
    # For a reset: the SHA-256 of the setup link given to the one who proposed it.
    # For a CA: the revocation reason.
    reason: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(Text, default="open")
    proposed_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    proposed_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    decided_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    closed_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))

    authority: Mapped[CertificateAuthority | None] = relationship()
    profile: Mapped[Profile | None] = relationship()
    user: Mapped[User | None] = relationship(foreign_keys=[user_id])
    proposed_by: Mapped[User] = relationship(foreign_keys=[proposed_by_id])
    decided_by: Mapped[User | None] = relationship(foreign_keys=[decided_by_id])
