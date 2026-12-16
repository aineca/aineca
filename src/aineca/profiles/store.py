# SPDX-License-Identifier: GPL-3.0-or-later
"""Profiles in the database: create, change (a new version each time), disable.

Each change is recorded in the audit chain, in the caller's transaction; the
caller commits. A legacy key exception has its own entry (ADR 0016), and so
has letting officers approve their own requests.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from aineca import audit
from aineca.models.pki import CertificateAuthority, Profile, ProfileVersion
from aineca.profiles import NAME, Problem, ProfileError, ProfileSpec, load, parse


class StaleVersionError(ValueError):
    """Raised when the profile changed since the caller read it."""


class UnchangedError(ValueError):
    """Raised for a change that changes nothing: no version is added."""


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


def _checked(session: Session, data: Mapping[str, Any], *extra: Problem) -> ProfileSpec:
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


def _record_self_approval(
    session: Session, profile: Profile, spec: ProfileSpec, before: ProfileSpec | None, actor: str
) -> None:
    if spec.self_approval == bool(before and before.self_approval):
        return
    audit.record(
        session,
        actor=actor,
        action=f"profile.self-approval.{'allow' if spec.self_approval else 'withdraw'}",
        target=target(profile),
        details={"version": profile.version},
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
    extra = []
    if not NAME.fullmatch(name):
        extra.append(Problem("name", "name", "invalid profile name"))
    elif find(session, name) is not None:
        extra.append(Problem("name", "exists", "this name is taken"))
    spec = _checked(session, content, *extra)
    profile = Profile(name=name, active=True, version=1)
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
    _record_self_approval(session, profile, spec, None, actor)
    return profile


def update(
    session: Session, profile: Profile, *, actor: str, base: int, content: Mapping[str, Any]
) -> Profile:
    """Change a profile's content, as a new version.

    Args:
        session: The database session.
        profile: The profile.
        actor: Who changes it.
        base: The version the change starts from.
        content: The whole new content.

    Returns:
        The profile.

    Raises:
        ProfileError: If the content is refused.
        StaleVersionError: If ``base`` is no longer the version in force.
        UnchangedError: If the content is the same.
    """
    session.refresh(profile, with_for_update=True)
    if profile.version != base:
        raise StaleVersionError(f"the profile is now at version {profile.version}")
    spec = _checked(session, content)
    if spec.self_approval and profile.approvals > 1:
        raise ProfileError(
            [
                Problem(
                    "self_approval", "several-approvals", "the profile asks for several approvals"
                )
            ]
        )
    before = spec_of(profile.current)
    old, new = before.content(), spec.content()
    if old == new:
        raise UnchangedError("nothing changed")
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
            "changes": {
                key: {"before": old[key], "after": new[key]} for key in new if old[key] != new[key]
            },
        },
    )
    _record_legacy(session, profile, spec, before, actor)
    _record_self_approval(session, profile, spec, before, actor)
    return profile


def set_active(session: Session, profile: Profile, *, actor: str, active: bool) -> None:
    """Enable a profile, or disable it so that nothing is issued under it.

    Args:
        session: The database session.
        profile: The profile.
        actor: Who does it.
        active: The state wanted.
    """
    session.refresh(profile, with_for_update=True)
    if profile.active == active:
        return
    profile.active = active
    audit.record(
        session,
        actor=actor,
        action="profile.enable" if active else "profile.disable",
        target=target(profile),
        details={"version": profile.version},
    )
