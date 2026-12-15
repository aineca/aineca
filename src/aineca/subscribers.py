# SPDX-License-Identifier: GPL-3.0-or-later
"""Subscribers' accounts, as registration officers manage them.

An officer only touches accounts whose one role is subscriber: resetting
anyone else's would be a way to take over their rights. Which profiles an
account may use is the exception, since it changes nothing but that.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from aineca import audit, officers
from aineca.auth import accounts
from aineca.auth.roles import SUBSCRIBER
from aineca.models.auth import User, UserRole
from aineca.models.pki import Profile
from aineca.models.ra import SubscriberProfile


class NotManageableError(ValueError):
    """Raised for an account that a registration officer may not change."""


def manageable(user: User) -> bool:
    """Whether a registration officer may change or reset this account.

    Args:
        user: The account.

    Returns:
        True if it is a subscriber and nothing else.
    """
    return set(user.role_names) == {SUBSCRIBER}


def _require_manageable(user: User) -> None:
    if not manageable(user):
        raise NotManageableError("this account has other roles: an administrator manages it")


def find(session: Session, username: str) -> User | None:
    """The subscriber with this user name.

    Args:
        session: The database session.
        username: The user name.

    Returns:
        The account, or None if there is none or it is not a subscriber.
    """
    user = accounts.find(session, username)
    return user if user is not None and SUBSCRIBER in user.role_names else None


def list_all(session: Session) -> list[User]:
    """The subscribers, by user name.

    Args:
        session: The database session.

    Returns:
        Every account with the subscriber role.
    """
    query = select(User).join(UserRole).where(UserRole.role == SUBSCRIBER)
    return list(session.scalars(query.order_by(User.username)))


def profiles_of(session: Session, user: User) -> list[Profile]:
    """The profiles a subscriber may ask certificates under.

    Args:
        session: The database session.
        user: The subscriber.

    Returns:
        The profiles, by name, the disabled ones included.
    """
    query = (
        select(Profile)
        .join(SubscriberProfile, SubscriberProfile.profile_id == Profile.id)
        .where(SubscriberProfile.user_id == user.id)
    )
    return list(session.scalars(query.order_by(Profile.name)))


def create(
    session: Session,
    *,
    actor: str,
    username: str,
    display_name: str = "",
    email: str = "",
    profiles: Iterable[str] = (),
    officer: User | None = None,
) -> tuple[User, str]:
    """Create a subscriber's account, to be set up through a one-time link.

    Args:
        session: The database session; the caller commits.
        actor: Who creates it.
        username: The user name.
        display_name: The name shown.
        email: An e-mail address, for information only.
        profiles: The names of the profiles it may use.
        officer: Who creates it: only their own profiles are accepted.

    Returns:
        The account and its setup link secret.

    Raises:
        AccountError: If the user name or a profile is refused.
    """
    user, secret = accounts.create(
        session,
        actor=actor,
        username=username,
        roles=[SUBSCRIBER],
        display_name=display_name,
        email=email,
    )
    set_profiles(session, user, actor=actor, names=profiles, officer=officer)
    return user, secret


def update(
    session: Session,
    user: User,
    *,
    actor: str,
    acting_user: User | None,
    **changes: Any,
) -> None:
    """Change a subscriber's name, e-mail address or state.

    Args:
        session: The database session; the caller commits.
        user: The subscriber.
        actor: Who changes it.
        acting_user: The account of who changes it.
        **changes: ``display_name``, ``email`` and ``active``.

    Raises:
        NotManageableError: If the account has another role.
    """
    _require_manageable(user)
    unknown = set(changes) - {"display_name", "email", "active"}
    if unknown:
        raise TypeError(f"not a registration officer's to change: {', '.join(sorted(unknown))}")
    accounts.update(session, user, actor=actor, acting_user=acting_user, **changes)


def reset(session: Session, user: User, *, actor: str) -> str:
    """Remove a subscriber's credentials and issue a setup link.

    Args:
        session: The database session; the caller commits.
        user: The subscriber.
        actor: Who resets it.

    Returns:
        The new setup link secret.

    Raises:
        NotManageableError: If the account has another role.
    """
    _require_manageable(user)
    return accounts.reset(session, user, actor=actor)


def set_profiles(
    session: Session,
    user: User,
    *,
    actor: str,
    names: Iterable[str],
    officer: User | None = None,
) -> None:
    """Choose the profiles a subscriber may ask certificates under.

    An officer only chooses among the profiles they are attached to; the
    subscriber keeps the others.

    Args:
        session: The database session; the caller commits.
        user: The subscriber.
        actor: Who chooses.
        names: The profiles' names, all of them.
        officer: Who chooses; None for no limit.

    Raises:
        AccountError: If a profile does not exist, or is not the officer's.
    """
    granted = profiles_of(session, user)
    if officer is not None:
        mine = {p.name for p in officers.profiles_of(session, officer)}
        names = set(names)
        if names - mine:
            raise accounts.AccountError(
                "profile", f"not one of your profiles: {', '.join(sorted(names - mine))}"
            )
        names |= {p.name for p in granted} - mine
    wanted = sorted(set(names))
    found = list(session.scalars(select(Profile).where(Profile.name.in_(wanted))))
    if len(found) != len(wanted):
        missing = sorted(set(wanted) - {p.name for p in found})
        raise accounts.AccountError("profile", f"no such profile: {', '.join(missing)}")
    before = [p.name for p in granted]
    if before == wanted:
        return
    session.execute(delete(SubscriberProfile).where(SubscriberProfile.user_id == user.id))
    session.add_all(SubscriberProfile(user_id=user.id, profile_id=p.id) for p in found)
    session.flush()
    audit.record(
        session,
        actor=actor,
        action="subscriber.profiles",
        target=accounts.target(user),
        details={"before": before, "after": wanted},
    )
