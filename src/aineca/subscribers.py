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
from typing import Any, Final

from sqlalchemy import ColumnElement, and_, delete, or_, select, true
from sqlalchemy.orm import Session

from aineca import audit, officers
from aineca.auth import accounts
from aineca.auth.roles import SUBSCRIBER
from aineca.models.auth import User, UserRole
from aineca.models.pki import Profile
from aineca.models.ra import OfficerEverywhere, ProfileOfficer, SubscriberProfile


class NotManageableError(ValueError):
    """Raised for an account that a registration officer may not change."""


# Who acts on subscribers: an officer, or ``UNLIMITED`` for administrators and
# the command line. Always given, so that no caller gets the unlimited view by
# forgetting it.
UNLIMITED: Final = None
Officer = User | None


def _theirs(user_id: Any) -> Any:
    return select(SubscriberProfile.profile_id).where(SubscriberProfile.user_id == user_id)


def _visible(officer: Officer) -> ColumnElement[bool]:
    """The subscribers an officer sees, as an SQL condition on :class:`User`."""
    if officer is None:
        return true()
    everywhere = select(OfficerEverywhere.user_id).where(OfficerEverywhere.user_id == officer.id)
    mine = select(ProfileOfficer.profile_id).where(ProfileOfficer.user_id == officer.id)
    return or_(
        everywhere.exists(),
        _theirs(User.id).where(SubscriberProfile.profile_id.in_(mine)).exists(),
    )


def _charge(officer: Officer) -> ColumnElement[bool]:
    """The subscribers an officer is in charge of, as an SQL condition on :class:`User`."""
    if officer is None:
        return true()
    everywhere = select(OfficerEverywhere.user_id).where(OfficerEverywhere.user_id == officer.id)
    mine = select(ProfileOfficer.profile_id).where(ProfileOfficer.user_id == officer.id)
    return or_(
        everywhere.exists(),
        and_(
            _theirs(User.id).exists(),
            ~_theirs(User.id).where(SubscriberProfile.profile_id.not_in(mine)).exists(),
        ),
    )


def may_see(session: Session, officer: Officer, user: User) -> bool:
    """Whether an officer sees a subscriber.

    Args:
        session: The database session.
        officer: The officer, or :data:`UNLIMITED`.
        user: The subscriber.

    Returns:
        True if the subscriber has one of the officer's profiles, or the
        officer is attached to every profile.
    """
    query = select(User.id).where(User.id == user.id, _visible(officer))
    return session.scalar(query) is not None


def in_charge(session: Session, officer: Officer, user: User) -> bool:
    """Whether an officer may change, disable or reset a subscriber.

    Args:
        session: The database session.
        officer: The officer, or :data:`UNLIMITED`.
        user: The subscriber.

    Returns:
        True if the account is only a subscriber's, and every one of its
        profiles (at least one) is the officer's.
    """
    if not manageable(user):
        return False
    query = select(User.id).where(User.id == user.id, _charge(officer))
    return session.scalar(query) is not None


def _require_in_charge(session: Session, officer: Officer, user: User) -> None:
    """Refuse an officer who is not in charge, the account's rows held meanwhile."""
    # Held until the commit: its profiles cannot change between the check and the act.
    session.refresh(user, with_for_update=True)
    _require_manageable(user)
    if not in_charge(session, officer, user):
        raise NotManageableError(
            "this account has profiles that are not yours: an administrator, or an officer "
            "of all its profiles, manages it"
        )


def manageable(user: User) -> bool:
    """Whether a registration officer may change or reset this account at all.

    Args:
        user: The account.

    Returns:
        True if it is a subscriber and nothing else.
    """
    return set(user.role_names) == {SUBSCRIBER}


def _require_manageable(user: User) -> None:
    if not manageable(user):
        raise NotManageableError("this account has other roles: an administrator manages it")


def find(session: Session, username: str, officer: Officer) -> User | None:
    """The subscriber with this user name.

    Args:
        session: The database session.
        username: The user name.
        officer: Who looks, or :data:`UNLIMITED`.

    Returns:
        The account, or None if there is none, it is not a subscriber, or
        the officer does not see it.
    """
    user = accounts.find(session, username)
    if user is None or SUBSCRIBER not in user.role_names:
        return None
    return user if may_see(session, officer, user) else None


def list_all(
    session: Session, officer: Officer, *, after: str = "", limit: int | None = None
) -> list[User]:
    """The subscribers, by user name.

    Args:
        session: The database session.
        officer: Who looks, or :data:`UNLIMITED`.
        after: Only the names after this one.
        limit: The most subscribers; all of them when None.

    Returns:
        The accounts with the subscriber role that the officer sees.
    """
    query = select(User).join(UserRole).where(UserRole.role == SUBSCRIBER, _visible(officer))
    return list(session.scalars(accounts.by_name(query, after=after, limit=limit)))


def charged(session: Session, officer: Officer, users: Iterable[User]) -> set[int]:
    """Which of these subscribers an officer is in charge of, in one query.

    Args:
        session: The database session.
        officer: The officer, or :data:`UNLIMITED`.
        users: The subscribers.

    Returns:
        The ids of those :func:`in_charge` would say yes to.
    """
    ids = [u.id for u in users if manageable(u)]
    if not ids:
        return set()
    return set(session.scalars(select(User.id).where(User.id.in_(ids), _charge(officer))))


def profiles_of_all(session: Session, users: Iterable[User]) -> dict[int, list[Profile]]:
    """The profiles of these subscribers, in one query.

    Args:
        session: The database session.
        users: The subscribers.

    Returns:
        Each one's profiles, as :func:`profiles_of` gives them, by user id.
    """
    found: dict[int, list[Profile]] = {u.id: [] for u in users}
    query = (
        select(SubscriberProfile.user_id, Profile)
        .join(Profile, SubscriberProfile.profile_id == Profile.id)
        .where(SubscriberProfile.user_id.in_(found))
    )
    for user_id, profile in session.execute(query.order_by(Profile.name)):
        found[user_id].append(profile)
    return found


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
    officer: Officer,
) -> tuple[User, str]:
    """Create a subscriber's account, to be set up through a one-time link.

    Args:
        session: The database session; the caller commits.
        actor: Who creates it.
        username: The user name.
        display_name: The name shown.
        email: An e-mail address, for information only.
        profiles: The names of the profiles it may use.
        officer: Who creates it: only their own profiles are accepted, and
            at least one, so that the account stays within their reach.

    Returns:
        The account and its setup link secret.

    Raises:
        AccountError: If the user name or a profile is refused.
    """
    profiles = list(profiles)
    user, secret = accounts.create(
        session,
        actor=actor,
        username=username,
        roles=[SUBSCRIBER],
        display_name=display_name,
        email=email,
        opened_by=officer,
    )
    if officer is not None and not profiles:
        raise accounts.AccountError("no-profile", "choose at least one of your profiles")
    set_profiles(session, user, actor=actor, names=profiles, officer=officer)
    return user, secret


def update(
    session: Session,
    user: User,
    *,
    actor: str,
    acting_user: Officer,
    **changes: Any,
) -> None:
    """Change a subscriber's name, e-mail address or state.

    Args:
        session: The database session; the caller commits.
        user: The subscriber.
        actor: Who changes it.
        acting_user: The officer who changes it, or :data:`UNLIMITED`.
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


def reset(session: Session, user: User, *, actor: str, officer: Officer) -> str:
    """Remove a subscriber's credentials and issue a setup link.

    The caller tells the subscriber (:func:`aineca.signup.tell_reset`) once
    it committed.

    Args:
        session: The database session; the caller commits.
        user: The subscriber.
        actor: Who resets it.
        officer: The officer who resets it, or :data:`UNLIMITED`.

    Returns:
        The new setup link secret.

    Raises:
        NotManageableError: If the account has another role, or a profile
            that is not the officer's.
    """
    _require_in_charge(session, officer, user)
    return accounts.reset(session, user, actor=actor, opened_by=officer)


def set_profiles(
    session: Session,
    user: User,
    *,
    actor: str,
    names: Iterable[str],
    officer: Officer,
) -> None:
    """Choose the profiles a subscriber may ask certificates under.

    An officer only chooses among the profiles they are attached to; the
    subscriber keeps the others.

    Args:
        session: The database session; the caller commits.
        user: The subscriber.
        actor: Who chooses.
        names: The profiles' names, all of them.
        officer: Who chooses, or :data:`UNLIMITED`.

    Raises:
        AccountError: If a profile does not exist, or is not the officer's.
    """
    session.refresh(user, with_for_update=True)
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
