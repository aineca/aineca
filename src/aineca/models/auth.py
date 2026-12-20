# SPDX-License-Identifier: GPL-3.0-or-later
"""Accounts, roles and authentication factors (ADR 0009, ADR 0027).

A password alone never opens a session: every account has at least one
second factor (a WebAuthn security key or passkey, or a TOTP application).
Secrets are stored as hashes (password, setup link, API tokens) or encrypted
(TOTP seed).
"""

from __future__ import annotations

import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import DateTime

from aineca.models import Base

ROLE_NAMES = ("admin", "ca", "ra", "auditor", "subscriber")


def _now_column() -> Mapped[datetime.datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now())


class User(Base):
    """A person who signs in."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("username ~ '^[a-z0-9][a-z0-9._-]{0,63}$'", name="username"),
        # An address its owner proved to read belongs to one account (ADR 0031).
        Index(
            "uq_users_confirmed_email",
            text("lower(email)"),
            unique=True,
            postgresql_where=text("email_verified IS NOT NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(Text, unique=True)
    display_name: Mapped[str] = mapped_column(Text, default="")
    email: Mapped[str] = mapped_column(Text, default="")
    # When the owner proved they read this address; None: nobody checked it.
    email_verified: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))
    # The last address the owner proved to read, kept when someone else types
    # another one: a reset is told there.
    confirmed_email: Mapped[str | None] = mapped_column(Text)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    # Argon2id, PHC string; empty until the account is set up.
    password_hash: Mapped[str] = mapped_column(Text, default="")
    # SHA-256 of the one-time setup link's secret, and when it expires.
    setup_hash: Mapped[bytes | None] = mapped_column(LargeBinary(32), unique=True)
    setup_expires: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))
    # Whoever created the account chose to send its setup link by e-mail: its
    # owner may ask for a new one there until the account is set up.
    setup_by_mail: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false")
    )
    # The waiting setup link was handed over, not sent by e-mail: while it
    # works, none goes by e-mail, which would replace it.
    setup_by_hand: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false")
    )
    # Bumped to end every session of the account at once.
    session_epoch: Mapped[int] = mapped_column(Integer, default=0)
    created: Mapped[datetime.datetime] = _now_column()
    last_login: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))

    roles: Mapped[list[UserRole]] = relationship(
        cascade="all, delete-orphan", lazy="selectin", order_by="UserRole.role"
    )
    webauthn: Mapped[list[WebAuthnCredential]] = relationship(
        cascade="all, delete-orphan", order_by="WebAuthnCredential.id"
    )
    totp: Mapped[TotpSecret | None] = relationship(cascade="all, delete-orphan")
    tokens: Mapped[list[ApiToken]] = relationship(
        cascade="all, delete-orphan", order_by="ApiToken.id"
    )
    certificates: Mapped[list[ClientCertificate]] = relationship(
        cascade="all, delete-orphan", order_by="ClientCertificate.id"
    )

    @property
    def role_names(self) -> frozenset[str]:
        """The account's roles."""
        return frozenset(role.role for role in self.roles)

    @property
    def label(self) -> str:
        """The display name, or the user name."""
        return self.display_name or self.username


class EmailConfirmation(Base):
    """A message sent to an address (ADR 0031).

    For ``address``: without an account, it starts a self-registration; with
    one, it changes the account's address. For ``setup``: it carries a new
    setup link to a subscriber who never set their account up; the job
    worker finds the account when the web pages could not say which. For
    ``resume``: a self-registration asked again, which became a setup link
    for the account its owner never set up.
    """

    __tablename__ = "email_confirmations"
    __table_args__ = (CheckConstraint("purpose IN ('address', 'setup', 'resume')", name="purpose"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    email: Mapped[str] = mapped_column(Text, index=True)
    # The address replaced, which is told about the change.
    previous: Mapped[str] = mapped_column(Text, default="")
    language: Mapped[str] = mapped_column(Text)
    # SHA-256 of the link's secret, made when the message is sent.
    secret_hash: Mapped[bytes | None] = mapped_column(LargeBinary(32), unique=True)
    expires: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))
    used: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))
    # The last try to send it failed: it does not count in the hourly limit.
    failed: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    created: Mapped[datetime.datetime] = _now_column()
    purpose: Mapped[str] = mapped_column(Text, default="address", server_default="address")
    # Who asked for it, for the audit entry written when it is sent.
    actor: Mapped[str] = mapped_column(Text, default="", server_default="")


class UserRole(Base):
    """One role held by an account."""

    __tablename__ = "user_roles"
    __table_args__ = (
        CheckConstraint(
            "role IN ('admin', 'ca', 'ra', 'auditor', 'subscriber')",
            name="role",
        ),
    )

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    role: Mapped[str] = mapped_column(Text, primary_key=True)


class AccountOpening(Base):
    """Someone created or reset an account for its owner, and got its setup link.

    For a while after, their approval of the owner's requests counts as the
    owner's own (:mod:`aineca.openings`).
    """

    __tablename__ = "account_openings"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    opened_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    at: Mapped[datetime.datetime] = _now_column()


class WebAuthnCredential(Base):
    """A security key or passkey."""

    __tablename__ = "webauthn_credentials"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(Text)
    credential_id: Mapped[bytes] = mapped_column(LargeBinary, unique=True)
    public_key: Mapped[bytes] = mapped_column(LargeBinary)  # COSE
    sign_count: Mapped[int] = mapped_column(BigInteger, default=0)
    transports: Mapped[list[str]] = mapped_column(JSONB, default=list)
    backed_up: Mapped[bool] = mapped_column(Boolean, default=False)
    created: Mapped[datetime.datetime] = _now_column()
    last_used: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))


class SigninFailures(Base):
    """Failed sign-ins of one account from one client address (ADR 0038)."""

    __tablename__ = "signin_failures"

    # The name as typed, or "-": unknown names are counted alike.
    account: Mapped[str] = mapped_column(Text, primary_key=True)
    # The client, or its /64 network for IPv6.
    address: Mapped[str] = mapped_column(Text, primary_key=True)
    failures: Mapped[int] = mapped_column(Integer)
    # Wrong second factors since the password was last given right.
    second_failures: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    locked_until: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))
    last_failure: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), index=True)
    # The WebAuthn challenge sent to the pair, taken once.
    challenge_sha256: Mapped[bytes | None] = mapped_column(LargeBinary(32))


class TotpSecret(Base):
    """A TOTP application's seed, encrypted (RFC 6238)."""

    __tablename__ = "totp_secrets"

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    secret: Mapped[bytes] = mapped_column(LargeBinary)
    # The last time step accepted, so that a code works only once.
    last_step: Mapped[int] = mapped_column(BigInteger, default=0)
    created: Mapped[datetime.datetime] = _now_column()


class ApiToken(Base):
    """A bearer token for the REST API.

    It acts with the roles chosen when it was made, among those its owner
    still holds.
    """

    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(Text)
    token_hash: Mapped[bytes] = mapped_column(LargeBinary(32), unique=True)
    created: Mapped[datetime.datetime] = _now_column()
    expires: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    last_used: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True))
    roles: Mapped[list[str]] = mapped_column(ARRAY(Text))


class TokenName(Base):
    """A name an account gave one of its API tokens, known once the token is gone.

    The audit log names a token by its name when it acts (ADR 0027): an account
    never gives two tokens the same name, so that the log tells which one
    acted. Only a SHA-256 fingerprint of the account and the folded name is
    kept (:func:`aineca.tokennames.name_digest`): personal data still, to be
    erased with the account's data by the retention job (ADR 0019).
    """

    __tablename__ = "api_token_names"
    __table_args__ = (CheckConstraint("length(digest) = 32", name="digest_length"),)

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    digest: Mapped[bytes] = mapped_column(LargeBinary(32), primary_key=True)


class WebSession(Base):
    """A signed-in session of the web pages; signing out deletes it.

    The cookie holds the session's secret; only its SHA-256 is stored.
    """

    __tablename__ = "web_sessions"

    id_hash: Mapped[bytes] = mapped_column(LargeBinary(32), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    started: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )


class ClientCertificate(Base):
    """A client certificate bound to an account, for mTLS (optional)."""

    __tablename__ = "client_certificates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    fingerprint: Mapped[bytes] = mapped_column(LargeBinary(32), unique=True)  # SHA-256
    subject: Mapped[str] = mapped_column(Text)
    issuer: Mapped[str] = mapped_column(Text)
    not_after: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    created: Mapped[datetime.datetime] = _now_column()


class CertificateChallenge(Base):
    """A pending proof that an account holds a client certificate's key.

    One per account at most; the code it gives is shown once and stored as
    a SHA-256 only. It ends when used, replaced or expired.
    """

    __tablename__ = "certificate_challenges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), unique=True)
    code_hash: Mapped[bytes] = mapped_column(LargeBinary(32), unique=True)
    expires: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True))
    created: Mapped[datetime.datetime] = _now_column()


def describe(user: User) -> dict[str, Any]:
    """The account's public fields, for the audit log and the API.

    Args:
        user: The account.

    Returns:
        User name, display name, e-mail and whether it was checked, roles and
        whether it is active.
    """
    return {
        "username": user.username,
        "display_name": user.display_name,
        "email": user.email,
        "email_verified": user.email_verified is not None,
        "roles": sorted(user.role_names),
        "active": user.active,
    }
