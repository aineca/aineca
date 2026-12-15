# SPDX-License-Identifier: GPL-3.0-or-later
"""CA certificate profiles in the database: create, change, disable (ADR 0032).

As for the other profiles, each change adds a version and is recorded in the
audit chain, in the caller's transaction; the caller commits.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from aineca import audit
from aineca.models.pki import CAProfile, CAProfileVersion
from aineca.profiles import NAME, Problem, ProfileError
from aineca.profiles.ca import CASpec, ProfileFile, load, parse
from aineca.profiles.store import StaleVersionError, UnchangedError

__all__ = [
    "StaleVersionError",
    "UnchangedError",
    "create",
    "file_of",
    "find",
    "list_all",
    "set_active",
    "target",
    "update",
]


def target(profile: CAProfile) -> str:
    """The audit target naming a CA certificate profile.

    Args:
        profile: The profile.

    Returns:
        ``ca-profile:<name>``.
    """
    return f"ca-profile:{profile.name}"


def list_all(session: Session) -> list[CAProfile]:
    """Every CA certificate profile, by name.

    Args:
        session: The database session.

    Returns:
        The profiles.
    """
    return list(session.scalars(select(CAProfile).order_by(CAProfile.name)))


def find(session: Session, name: str) -> CAProfile | None:
    """The CA certificate profile with this name.

    Args:
        session: The database session.
        name: The name.

    Returns:
        The profile, or None.
    """
    return session.scalars(select(CAProfile).where(CAProfile.name == name)).first()


def file_of(profile: CAProfile, version: CAProfileVersion) -> ProfileFile:
    """A version as the file that a ceremony reads.

    Args:
        profile: The profile.
        version: One of its versions.

    Returns:
        The file.
    """
    return ProfileFile(profile.name, version.number, load(version.content))


def _checked(data: Mapping[str, Any], *extra: Problem) -> CASpec:
    try:
        spec = parse(data)
    except ProfileError as exc:
        raise ProfileError([*extra, *exc.problems]) from None
    if extra:
        raise ProfileError(extra)
    return spec


def _add_version(session: Session, profile: CAProfile, spec: CASpec, actor: str) -> None:
    session.add(
        CAProfileVersion(
            profile_id=profile.id, number=profile.version, content=spec.content(), author=actor
        )
    )
    session.flush()
    session.expire(profile, ["current", "versions"])


def create(session: Session, *, actor: str, name: str, content: Mapping[str, Any]) -> CAProfile:
    """Create a CA certificate profile, with its first version.

    Args:
        session: The database session.
        actor: Who creates it.
        name: Lower-case letters, digits, dot, dash and underscore; never changes.
        content: The content, with the fields of :class:`CASpec`.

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
    spec = _checked(content, *extra)
    profile = CAProfile(name=name, active=True, version=1)
    session.add(profile)
    session.flush()
    _add_version(session, profile, spec, actor)
    audit.record(
        session,
        actor=actor,
        action="ca-profile.create",
        target=target(profile),
        details={
            "version": 1,
            "content": spec.content(),
            "file_sha256": file_of(profile, profile.current).sha256,
        },
    )
    return profile


def update(
    session: Session, profile: CAProfile, *, actor: str, base: int, content: Mapping[str, Any]
) -> CAProfile:
    """Change a CA certificate profile's content, as a new version.

    Args:
        session: The database session.
        profile: The profile.
        actor: Who changes it.
        base: The version the change starts from.
        content: The whole new content.

    Returns:
        The profile.

    Raises:
        ProfileError: If the content is refused, or is for the other kind of CA.
        StaleVersionError: If ``base`` is no longer the version in force.
        UnchangedError: If the content is the same.
    """
    session.refresh(profile, with_for_update=True)
    if profile.version != base:
        raise StaleVersionError(f"the profile is now at version {profile.version}")
    old = load(profile.current.content)
    extra = []
    if content.get("kind") != old.kind:
        extra.append(Problem("kind", "kind-change", f"this profile is for a {old.kind} CA"))
    spec = _checked(content, *extra)
    if spec == old:
        raise UnchangedError("nothing changed")
    profile.version += 1
    session.flush()
    _add_version(session, profile, spec, actor)
    before, after = old.content(), spec.content()
    audit.record(
        session,
        actor=actor,
        action="ca-profile.update",
        target=target(profile),
        details={
            "version": profile.version,
            "changes": {
                key: {"before": before[key], "after": after[key]}
                for key in after
                if before[key] != after[key]
            },
            "file_sha256": file_of(profile, profile.current).sha256,
        },
    )
    return profile


def set_active(session: Session, profile: CAProfile, *, actor: str, active: bool) -> None:
    """Enable a profile, or disable it so that its file is no longer offered.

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
        action="ca-profile.enable" if active else "ca-profile.disable",
        target=target(profile),
        details={"version": profile.version},
    )
