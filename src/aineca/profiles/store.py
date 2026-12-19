# SPDX-License-Identifier: GPL-3.0-or-later
"""Profiles in the database: create, change (a new version each time), disable.

Each change is recorded in the audit chain, in the caller's transaction; the
caller commits. A legacy key exception has its own entry (ADR 0016), and so
has letting officers approve their own requests.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from aineca import audit
from aineca.audit.chain import now
from aineca.models.pki import CAProfile, CertificateAuthority, Profile, ProfileVersion
from aineca.models.ra import Proposal
from aineca.profiles import NAME, Problem, ProfileError, ProfileSpec, load, parse


class StaleVersionError(ValueError):
    """Raised when the profile changed since the caller read it."""


class NeedsSecondError(ValueError):
    """The change opens or widens an exception to the floor: two CA administrators take it."""


class UnchangedError(ValueError):
    """Raised for a change that changes nothing: no version is added."""


def name_problems(name: str, *, taken: Callable[[str], bool]) -> list[Problem]:
    """What is wrong with a new profile's name, for either kind of profile.

    Args:
        name: The name, stripped.
        taken: Whether a profile of the same kind has a name already; asked
            only for a valid name.

    Returns:
        The problems, if any.
    """
    if not NAME.fullmatch(name):
        return [Problem("name", "name", "invalid profile name")]
    if taken(name):
        return [Problem("name", "exists", "this name is taken")]
    return []


def lock_version(session: Session, profile: Profile | CAProfile, base: int) -> None:
    """Lock a profile for a change made on version ``base``.

    Args:
        session: The database session.
        profile: The profile, of either kind.
        base: The version the change starts from.

    Raises:
        StaleVersionError: If ``base`` is no longer the version in force.
    """
    session.refresh(profile, with_for_update=True)
    if profile.version != base:
        raise StaleVersionError(f"the profile is now at version {profile.version}")


def changes(before: Mapping[str, Any], after: Mapping[str, Any]) -> dict[str, Any]:
    """The fields a new version changed, for the audit chain.

    Args:
        before: The content in force.
        after: The new content, with the same fields.

    Returns:
        Each changed field, with its value before and after.
    """
    return {
        key: {"before": before[key], "after": after[key]}
        for key in after
        if before[key] != after[key]
    }


def target(profile: Profile) -> str:
    """The audit target naming a profile.

    Args:
        profile: The profile.

    Returns:
        ``profile:<name>``.
    """
    return f"profile:{profile.name}"


def find(session: Session, name: str) -> Profile | None:
    """The profile with this name.

    Args:
        session: The database session.
        name: The name.

    Returns:
        The profile, or None.
    """
    return session.scalars(select(Profile).where(Profile.name == name)).first()


def spec_of(version: ProfileVersion) -> ProfileSpec:
    """Read a stored version.

    Args:
        version: The version.

    Returns:
        Its content.
    """
    return load(version.content)


def _check_authorities(session: Session, spec: ProfileSpec) -> list[Problem]:
    problems = []
    for hierarchy, name in spec.authorities.items():
        # Locked until the transaction ends, so that it is not removed meanwhile.
        ca = session.scalars(
            select(CertificateAuthority)
            .where(CertificateAuthority.name == name)
            .with_for_update(read=True)
        ).first()
        if ca is None or ca.hierarchy != hierarchy:
            found = ("authority", f"no CA of this hierarchy is named {name}")
        elif ca.is_root:
            found = ("authority-root", "a root only certifies CAs: choose a subordinate CA")
        elif ca.expired:
            found = ("authority-expired", "this CA has expired")
        elif ca.distrusted:
            found = ("authority-revoked", "this CA, or one above it, is revoked")
        else:
            continue
        problems.append(Problem(f"authorities.{hierarchy}", *found))
    return problems


def checked(session: Session, data: Mapping[str, Any], *extra: Problem) -> ProfileSpec:
    """Parse a profile's content and check the CAs it names.

    Args:
        session: The database session.
        data: The content.
        *extra: Problems found already, such as with the name.

    Returns:
        The profile's rules.

    Raises:
        ProfileError: If anything is wrong.
    """
    problems = list(extra)
    spec = None
    try:
        spec = parse(data)
    except ProfileError as exc:
        problems += exc.problems
    else:
        problems += _check_authorities(session, spec)
    if problems or spec is None:
        raise ProfileError(problems)
    return spec


def _add_version(session: Session, profile: Profile, spec: ProfileSpec, actor: str) -> None:
    session.add(
        ProfileVersion(
            profile_id=profile.id, number=profile.version, content=spec.content(), author=actor
        )
    )
    session.flush()
    session.expire(profile, ["current", "versions"])


def _record_legacy(
    session: Session, profile: Profile, spec: ProfileSpec, before: ProfileSpec | None, actor: str
) -> None:
    was = list(before.legacy_key_types) if before else []
    reason = before.legacy_reason if before else ""
    if was == list(spec.legacy_key_types) and reason == spec.legacy_reason:
        return
    audit.record(
        session,
        actor=actor,
        action="profile.legacy.allow" if spec.legacy_key_types else "profile.legacy.withdraw",
        target=target(profile),
        details={
            "version": profile.version,
            "key_types": list(spec.legacy_key_types),
            "before": was,
            "reason": spec.legacy_reason,
        },
    )


def create(session: Session, *, actor: str, name: str, content: Mapping[str, Any]) -> Profile:
    """Create a profile, with its first version.

    Args:
        session: The database session.
        actor: Who creates it.
        name: Lower-case letters, digits, dot, dash and underscore; never changes.
        content: The content, with the fields of :class:`ProfileSpec`.

    Returns:
        The profile.

    Raises:
        ProfileError: If the name or the content is refused.
    """
    name = name.strip()
    extra = name_problems(name, taken=lambda wanted: find(session, wanted) is not None)
    spec = checked(session, content, *extra)
    # With an exception to the floor, it waits for two CA administrators to
    # enable it (ADR 0040).
    profile = Profile(name=name, active=not spec.legacy_key_types, version=1)
    session.add(profile)
    session.flush()
    _add_version(session, profile, spec, actor)
    audit.record(
        session,
        actor=actor,
        action="profile.create",
        target=target(profile),
        details={"version": 1, "content": spec.content()},
    )
    _record_legacy(session, profile, spec, None, actor)
    return profile


def _end_proposals(session: Session, profile: Profile, actor: str) -> None:
    """End the open proposal about the profile: what it was made on changed."""
    for proposal in session.scalars(
        select(Proposal)
        .where(Proposal.profile_id == profile.id, Proposal.status == "open")
        .with_for_update()
    ):
        proposal.status, proposal.closed_at = "ended", now()
        audit.record(
            session,
            actor=actor,
            action="dual.end",
            target=target(profile),
            details={"proposal": proposal.id, "kind": proposal.kind, "version": profile.version},
        )


def update(
    session: Session,
    profile: Profile,
    *,
    actor: str,
    base: int,
    content: Mapping[str, Any],
    approved: bool = False,
) -> Profile:
    """Change a profile's content, as a new version.

    Args:
        session: The database session.
        profile: The profile.
        actor: Who changes it.
        base: The version the change starts from.
        content: The whole new content.
        approved: Whether a second CA administrator approved it, when it
            opens or widens the exception to the floor.

    Returns:
        The profile.

    Raises:
        NeedsSecondError: If it opens or widens the exception, unapproved.
        ProfileError: If the content is refused.
        StaleVersionError: If ``base`` is no longer the version in force.
        UnchangedError: If the content is the same.
    """
    lock_version(session, profile, base)
    spec = checked(session, content)
    before = spec_of(profile.current)
    old, new = before.content(), spec.content()
    if old == new:
        raise UnchangedError("nothing changed")
    if not approved and not set(spec.legacy_key_types) <= set(before.legacy_key_types):
        raise NeedsSecondError("a second CA administrator approves a wider exception")
    profile.version += 1
    session.flush()
    _add_version(session, profile, spec, actor)
    audit.record(
        session,
        actor=actor,
        action="profile.update",
        target=target(profile),
        details={
            "version": profile.version,
            "changes": changes(old, new),
        },
    )
    _record_legacy(session, profile, spec, before, actor)
    _end_proposals(session, profile, actor)
    return profile


def set_active(
    session: Session, profile: Profile, *, actor: str, active: bool, approved: bool = False
) -> None:
    """Enable a profile, or disable it so that nothing is issued under it.

    Args:
        session: The database session.
        profile: The profile.
        actor: Who does it.
        active: The state wanted.
        approved: Whether a second CA administrator approved enabling it
            with its exception to the floor.

    Raises:
        NeedsSecondError: If it would be enabled with an exception, unapproved.
    """
    session.refresh(profile, with_for_update=True)
    if profile.active == active:
        return
    if active and not approved and spec_of(profile.current).legacy_key_types:
        raise NeedsSecondError("a second CA administrator approves enabling it")
    # A proposal was made on the state it had: it ends, as for a new version.
    _end_proposals(session, profile, actor)
    profile.active = active
    audit.record(
        session,
        actor=actor,
        action="profile.enable" if active else "profile.disable",
        target=target(profile),
        details={"version": profile.version},
    )
