# SPDX-License-Identifier: GPL-3.0-or-later
"""API tokens: random bearer secrets, stored as SHA-256 hashes."""

from __future__ import annotations

import datetime
import hashlib
import secrets
from collections.abc import Iterable
from typing import Final

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from aineca import tokennames
from aineca.audit import chain
from aineca.models.auth import ApiToken, TokenName, User

PREFIX: Final = "aineca_"
MAX_DAYS: Final = 365
MAX_LENGTH: Final = 100
MAX_NAME: Final = 100  # of a token or a security key


def digest(token: str) -> bytes:
    """The stored form of a token.

    Args:
        token: The token.

    Returns:
        Its SHA-256.
    """
    return hashlib.sha256(token.encode()).digest()


class NameTakenError(ValueError):
    """The account already gave one of its tokens, even a past one, this name."""


def create(
    session: Session, user: User, name: str, days: int, roles: Iterable[str]
) -> tuple[ApiToken, str]:
    """Create a token for an account.

    Args:
        session: The database session.
        user: The owner.
        name: What the token is for.
        days: How long it lasts, from 1 to :data:`MAX_DAYS`.
        roles: The roles it acts with, among the owner's.

    Raises:
        ValueError: If no role is given, or one the owner does not hold, or
            if the name shows nothing.
        NameTakenError: If the account already gave a token this name.

    Returns:
        The stored token and its secret, shown once.
    """
    if not tokennames.fold(name):
        raise ValueError("a token's name must show something")
    chosen = sorted(set(roles))
    if not chosen or not set(chosen) <= user.role_names:
        raise ValueError("a token acts with some of its owner's roles, and no other")
    # The audit log names the token: one name, one token, ever (ADR 0043).
    # A name taken, even by a request at the same moment, adds no row.
    taken = (
        insert(TokenName)
        .values(user_id=user.id, digest=tokennames.name_digest(user.id, name))
        .on_conflict_do_nothing(index_elements=[TokenName.user_id, TokenName.digest])
        .returning(TokenName.user_id)
    )
    if session.execute(taken).first() is None:
        raise NameTakenError(name)
    secret = PREFIX + secrets.token_urlsafe(32)
    token = ApiToken(
        roles=chosen,
        user_id=user.id,
        name=name,
        token_hash=digest(secret),
        expires=chain.now() + datetime.timedelta(days=max(1, min(days, MAX_DAYS))),
    )
    session.add(token)
    session.flush()
    return token, secret


def find(session: Session, secret: str) -> ApiToken | None:
    """The live token with this secret.

    Args:
        session: The database session.
        secret: The bearer secret.

    Returns:
        The token, or None if unknown or expired.
    """
    if not secret.startswith(PREFIX) or len(secret) > MAX_LENGTH:
        return None
    token = session.scalars(select(ApiToken).where(ApiToken.token_hash == digest(secret))).first()
    if token is None or token.expires <= chain.now():
        return None
    return token
