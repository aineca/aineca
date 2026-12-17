# SPDX-License-Identifier: GPL-3.0-or-later
"""Subscribers' accounts, as registration officers manage them.

An officer only touches accounts whose one role is subscriber: resetting
anyone else's would be a way to take over their rights. Which profiles an
account may use is the exception, since it changes nothing but that.

An officer sees the subscribers that have one of their profiles, or none
yet, and changes, disables or resets only those whose every profile is
theirs: otherwise an administrator does, or an officer of every profile.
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


def _profile_ids(session: Session, user: User) -> set[int]:
    query = select(SubscriberProfile.profile_id).where(SubscriberProfile.user_id == user.id)
    return set(session.scalars(query))


def _officer_profiles(session: Session, officer: User) -> set[int] | None:
    """The ids of an officer's profiles; None for an officer of every profile."""
    if officer.id in officers.everywhere(session):
        return None
    return {p.id for p in officers.profiles_of(session, officer)}


def may_see(session: Session, officer: User | None, user: User) -> bool:
    """Whether an officer sees a subscriber.

    Args:
        session: The database session.
        officer: The officer; None for no limit.
        user: The subscriber.

    Returns:
        True if the subscriber has one of the officer's profiles, or none.
    """
    mine = None if officer is None else _officer_profiles(session, officer)
    theirs = _profile_ids(session, user)
    return mine is None or not theirs or bool(theirs & mine)


def in_charge(session: Session, officer: User | None, user: User) -> bool:
    """Whether an officer may change, disable or reset a subscriber.

    Args:
        session: The database session.
        officer: The officer; None for no limit.
        user: The subscriber.

    Returns:
        True if the account is only a subscriber's, and every one of its
        profiles (at least one) is the officer's.
    """
    if not manageable(user):
        return False
    mine = None if officer is None else _officer_profiles(session, officer)
    theirs = _profile_ids(session, user)
    return mine is None or (bool(theirs) and theirs <= mine)


def _require_in_charge(session: Session, officer: User | None, user: User) -> None:
    _require_manageable(user)
    if not in_charge(session, officer, user):
        raise NotManageableError(
            "this account has profiles that are not yours: an administrator, or an officer "
            "of all its profiles, manages it"
        )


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


def find(session: Session, username: str, officer: User | None = None) -> User | None:
    """The subscriber with this user name.

    Args:
        session: The database session.
        username: The user name.
        officer: Who looks; None for no limit.

    Returns:
        The account, or None if there is none, it is not a subscriber, or
        the officer does not see it.
    """
    user = accounts.find(session, username)
    if user is None or SUBSCRIBER not in user.role_names:
        return None
    return user if may_see(session, officer, user) else None


def list_all(session: Session, officer: User | None = None) -> list[User]:
    """The subscribers, by user name.

    Args:
        session: The database session.
        officer: Who looks; None for no limit.

    Returns:
        Every account with the subscriber role that the officer sees.
    """
    query = select(User).join(UserRole).where(UserRole.role == SUBSCRIBER)
    found = session.scalars(query.order_by(User.username))
    return [user for user in found if may_see(session, officer, user)]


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
        acting_user: The officer who changes it; None for no limit.
        **changes: ``display_name``, ``email`` and ``active``.

    Raises:
        NotManageableError: If the account has another role, or a profile
            that is not the officer's.
    """
    _require_in_charge(session, acting_user, user)
    unknown = set(changes) - {"display_name", "email", "active"}
    if unknown:
        raise TypeError(f"not a registration officer's to change: {', '.join(sorted(unknown))}")
    accounts.update(session, user, actor=actor, acting_user=acting_user, **changes)


def reset(session: Session, user: User, *, actor: str, officer: User | None) -> str:
    """Remove a subscriber's credentials and issue a setup link.

    The caller tells the subscriber (:func:`aineca.signup.tell_reset`) once
    it committed.

    Args:
        session: The database session; the caller commits.
        user: The subscriber.
        actor: Who resets it.
        officer: The officer who resets it; None for no limit.

    Returns:
        The new setup link secret.

    Raises:
        NotManageableError: If the account has another role, or a profile
            that is not the officer's.
    """
    _require_in_charge(session, officer, user)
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
