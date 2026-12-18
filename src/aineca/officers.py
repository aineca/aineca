# SPDX-License-Identifier: GPL-3.0-or-later
"""Which registration officers decide under which profile, and how many must.

A CA administrator attaches each officer to some profiles, or to all of them,
and sets how many officers approve a request. A request keeps the officers and
the number in force when it was filed: later changes do not touch it.

Every change is recorded in the audit chain in the caller's transaction; the
caller commits.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from sqlalchemy import ColumnElement, delete, or_, select
from sqlalchemy.orm import Session

from aineca import audit
from aineca.auth import accounts
from aineca.auth.roles import RA
from aineca.models.auth import User, UserRole
from aineca.models.pki import Profile
from aineca.models.ra import CertificateRequest, OfficerEverywhere, ProfileOfficer, RequestOfficer
from aineca.profiles import store

# Where an officer attached when a request was filed still has to follow it.
IN_PROGRESS = ("pending", "failed", "approved")


class OfficerError(ValueError):
    """Raised for a change that is refused; ``code`` names the reason."""

    def __init__(self, code: str, message: str, profile: str = "") -> None:
        """Create the error.

        Args:
            code: A short reason, such as ``not-enough``.
            message: The explanation.
            profile: The profile it is about.
        """
        super().__init__(message)
        self.code = code
        self.profile = profile


def list_all(session: Session, *, after: str = "", limit: int | None = None) -> list[User]:
    """The registration officers, by user name.

    Args:
        session: The database session.
        after: Only the names after this one.
        limit: The most officers; all of them when None.

    Returns:
        The accounts with the RA role, the disabled ones included.
    """
    query = select(User).join(UserRole).where(UserRole.role == RA)
    return list(session.scalars(accounts.by_name(query, after=after, limit=limit)))


def everywhere(session: Session) -> set[int]:
    """The accounts attached to every profile.

    Args:
        session: The database session.

    Returns:
        Their ids.
    """
    return set(session.scalars(select(OfficerEverywhere.user_id)))


def chosen(session: Session, profile: Profile) -> set[int]:
    """The accounts attached to this very profile.

    Args:
        session: The database session.
        profile: The profile.

    Returns:
        Their ids, without those attached to every profile.
    """
    query = select(ProfileOfficer.user_id).where(ProfileOfficer.profile_id == profile.id)
    return set(session.scalars(query))


def attached(session: Session, profile: Profile) -> list[User]:
    """The officers who can decide under a profile.

    Args:
        session: The database session.
        profile: The profile.

    Returns:
        Officers whose account is active, by user name.
    """
    ids = everywhere(session) | chosen(session, profile)
    return [user for user in list_all(session) if user.active and user.id in ids]


def _profile_ids(user: User) -> ColumnElement[bool]:
    """Whether a profile is one of an officer's, as an SQL condition."""
    return or_(
        select(OfficerEverywhere.user_id).where(OfficerEverywhere.user_id == user.id).exists(),
        Profile.id.in_(select(ProfileOfficer.profile_id).where(ProfileOfficer.user_id == user.id)),
    )


def profiles_of(session: Session, user: User) -> list[Profile]:
    """The profiles an officer is attached to.

    Args:
        session: The database session.
        user: The officer.

    Returns:
        The profiles, by name, the disabled ones included.
    """
    return list(session.scalars(select(Profile).where(_profile_ids(user)).order_by(Profile.name)))


def profiles_of_all(session: Session, users: Iterable[User]) -> dict[int, list[Profile]]:
    """The profiles of these officers, in two queries whatever their number.

    Args:
        session: The database session.
        users: The officers.

    Returns:
        Each one's profiles, as :func:`profiles_of` gives them, by user id.
    """
    found: dict[int, list[Profile]] = {u.id: [] for u in users}
    every = everywhere(session) & found.keys()
    if every:
        every_profile = list(session.scalars(select(Profile).order_by(Profile.name)))
        for user_id in every:
            found[user_id] = list(every_profile)
    rest = found.keys() - every
    if rest:
        query = (
            select(ProfileOfficer.user_id, Profile)
            .join(Profile, ProfileOfficer.profile_id == Profile.id)
            .where(ProfileOfficer.user_id.in_(rest))
        )
        for user_id, profile in session.execute(query.order_by(Profile.name)):
            found[user_id].append(profile)
    return found


def may_see(user: User, *, in_progress: bool = True) -> ColumnElement[bool]:
    """Which requests an officer sees, as an SQL condition.

    Args:
        user: The officer.
        in_progress: Also those in progress that they were to decide on when
            the request was filed, even if detached from the profile since.

    Returns:
        A condition on :class:`CertificateRequest`.
    """
    own = CertificateRequest.profile_id.in_(select(Profile.id).where(_profile_ids(user)))
    if not in_progress:
        return own
    named = select(RequestOfficer.request_id).where(RequestOfficer.user_id == user.id)
    return or_(own, CertificateRequest.status.in_(IN_PROGRESS) & CertificateRequest.id.in_(named))


def _not_enough(name: str, approvals: int, count: int) -> OfficerError:
    return OfficerError(
        "not-enough",
        f"profile {name} needs {approvals} approvals, and would have {count} active officers",
        name,
    )


def _check_enough(session: Session, profile: Profile) -> None:
    count = len(attached(session, profile))
    if profile.approvals > count:
        raise _not_enough(profile.name, profile.approvals, count)


def set_approval(
    session: Session, profile: Profile, *, actor: str, approvals: int, names: Iterable[str]
) -> None:
    """Set who decides under a profile, and how many of them must approve.

    Args:
        session: The database session; the caller commits.
        profile: The profile.
        actor: Who changes it.
        approvals: How many officers approve each request.
        names: The officers attached to this very profile, all of them.

    Raises:
        OfficerError: If there are fewer officers than approvals, the profile
            lets officers approve their own requests and asks for several
            approvals, or an account is not an officer's.
    """
    session.refresh(profile, with_for_update=True)
    if approvals < 1:
        raise OfficerError("approvals", "at least one approval is needed", profile.name)
    if approvals > 1 and profile.self_approval:
        raise OfficerError(
            "self-approval",
            "the profile lets officers approve their own requests: one approval only",
            profile.name,
        )
    # The officers' accounts held, read afterwards: none loses the role meanwhile.
    session.execute(
        select(User.id)
        .join(UserRole)
        .where(UserRole.role == RA)
        .with_for_update(read=True, of=User)
    )
    officers = {user.username: user for user in list_all(session)}
    wanted = sorted(set(names))
    unknown = [name for name in wanted if name not in officers]
    if unknown:
        raise OfficerError("unknown", f"not registration officers: {', '.join(unknown)}")
    if approvals > len(officers):  # checked before it is written
        raise _not_enough(profile.name, approvals, len(officers))
    ids = chosen(session, profile)
    before: dict[str, Any] = {
        "approvals": profile.approvals,
        "officers": list(
            session.scalars(select(User.username).where(User.id.in_(ids)).order_by(User.username))
        ),
    }
    after: dict[str, Any] = {"approvals": approvals, "officers": wanted}
    profile.approvals = approvals
    session.execute(delete(ProfileOfficer).where(ProfileOfficer.profile_id == profile.id))
    session.add_all(
        ProfileOfficer(profile_id=profile.id, user_id=officers[name].id) for name in wanted
    )
    session.flush()
    _check_enough(session, profile)
    if before != after:
        audit.record(
            session,
            actor=actor,
            action="profile.approval",
            target=store.target(profile),
            details={"before": before, "after": after},
        )


def set_everywhere(session: Session, user: User, *, actor: str, value: bool) -> None:
    """Attach an officer to every profile, later ones included, or stop.

    Args:
        session: The database session; the caller commits.
        user: The officer.
        actor: Who changes it.
        value: Whether they are attached to every profile.

    Raises:
        OfficerError: If the account is not an officer's, or an active profile
            would have fewer officers than it needs approvals.
    """
    # Held, so that it does not lose the role meanwhile; its roles read again.
    session.flush()
    session.refresh(user, with_for_update={"read": True})
    if RA not in user.role_names:
        raise OfficerError("unknown", f"not a registration officer: {user.username}")
    # Locked, so that no profile asks for more approvals meanwhile.
    profiles = session.scalars(
        select(Profile)
        .order_by(Profile.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    if (user.id in everywhere(session)) == value:
        return
    if value:
        session.add(OfficerEverywhere(user_id=user.id))
    else:
        session.execute(delete(OfficerEverywhere).where(OfficerEverywhere.user_id == user.id))
    session.flush()
    if not value and user.active:
        for profile in profiles:
            if profile.active:
                _check_enough(session, profile)
    audit.record(
        session,
        actor=actor,
        action=f"officer.every-profile.{'allow' if value else 'withdraw'}",
        target=accounts.target(user),
    )


def set_self_approval(session: Session, officer: User, *, actor: str, names: Iterable[str]) -> None:
    """Choose under which of an officer's profiles officers may approve their own requests.

    Profiles the officer is not attached to stay as they are. It counts only
    while administrators allow self-approval, and only under a profile that
    asks for one approval.

    Args:
        session: The database session; the caller commits.
        officer: The registration officer.
        actor: The same, for the audit log.
        names: The profiles to allow it under; the officer's others withdraw it.

    Raises:
        OfficerError: If a profile is not one of the officer's, or asks for
            several approvals.
    """
    # All locked at once, before any audit entry, in the order every change to
    # profiles takes; then read again, so that a change committed meanwhile
    # counts: the officers, or the approvals asked for.
    session.execute(
        select(Profile)
        .where(_profile_ids(officer))
        .order_by(Profile.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    mine = sorted(profiles_of(session, officer), key=lambda found: found.id)
    wanted = set(names)
    strangers = wanted - {profile.name for profile in mine}
    if strangers:
        raise OfficerError("profile", f"not one of your profiles: {', '.join(sorted(strangers))}")
    for profile in mine:
        value = profile.name in wanted
        if profile.self_approval == value:
            continue
        if value and profile.approvals > 1:
            raise OfficerError(
                "several-approvals", "the profile asks for several approvals", profile.name
            )
        profile.self_approval = value
        audit.record(
            session,
            actor=actor,
            action=f"profile.self-approval.{'allow' if value else 'withdraw'}",
            target=store.target(profile),
        )
    session.flush()
