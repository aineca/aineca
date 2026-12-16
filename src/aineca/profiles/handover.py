# SPDX-License-Identifier: GPL-3.0-or-later
"""One command that fetches a CA profile's file on the ceremony's machine (ADR 0032).

The command carries a token that works once, for a few minutes, and only for
one version of one profile. Valkey keeps its hash, and forgets it by itself.
The token is no proof of what the file says: the ceremony checks the file's
fingerprint, whichever way the file came.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import secrets
import shlex
from dataclasses import dataclass
from typing import Final

from flask import current_app, url_for
from sqlalchemy.orm import Session

from aineca import audit
from aineca.audit import chain
from aineca.jobs import get_redis
from aineca.models.pki import CAProfile, CAProfileVersion
from aineca.profiles.ca import ProfileFile
from aineca.profiles.ca_store import file_of, target

MINUTES: Final = 15
MAX_TOKEN: Final = 100
_KEY: Final = "aineca:ca-profile-download:"


class HandoverError(ValueError):
    """Raised when no command can be made.

    Attributes:
        code: ``disabled`` (the profile is) or ``address`` (no ``public_url``).
    """

    def __init__(self, code: str, message: str) -> None:
        """Remember why.

        Args:
            code: The reason, for the pages to translate.
            message: The reason in English.
        """
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Download:
    """A download that was just allowed; the token is not kept anywhere else."""

    url: str
    token: str
    expires: datetime.datetime
    file: ProfileFile

    @property
    def command(self) -> str:
        """The shell commands that fetch the file, then check it."""
        name = self.file.filename
        return (
            f'curl -fsS -H "Authorization: Bearer {self.token}" \\\n'
            f"  -o {shlex.quote(name)} \\\n"
            f"  {shlex.quote(self.url)} \\\n"
            f'  && echo "{self.file.sha256}  {name}" | sha256sum -c'
        )


def _key(token: str) -> str:
    return _KEY + hashlib.sha256(token.encode()).hexdigest()


def allow(
    session: Session, profile: CAProfile, version: CAProfileVersion, *, actor: str
) -> Download:
    """Allow one download of a version, without signing in; the caller commits.

    Args:
        session: The database session.
        profile: The profile.
        version: One of its versions.
        actor: Who allows it.

    Returns:
        The address and the token, to show once.

    Raises:
        HandoverError: If the profile is disabled, or AINECA does not know its
            own address.
        redis.exceptions.RedisError: If Valkey is out of reach.
    """
    if not profile.active:
        raise HandoverError("disabled", "this profile is disabled")
    base = current_app.config["PUBLIC_URL"].rstrip("/")
    if not base:
        raise HandoverError("address", "public_url is not set")
    file, token = file_of(profile, version), secrets.token_urlsafe(32)
    life = datetime.timedelta(minutes=MINUTES)
    claim = {"profile": profile.name, "version": version.number, "actor": actor}
    get_redis().set(_key(token), json.dumps(claim), ex=life)
    audit.record(
        session,
        actor=actor,
        action="ca-profile.download.allow",
        target=target(profile),
        details={"version": version.number, "file_sha256": file.sha256, "minutes": MINUTES},
    )
    path = url_for(
        "ca_profiles.fetch",
        name=profile.name,
        number=version.number,
        filename=file.filename.removesuffix(".json"),
    )
    return Download(f"{base}{path}", token, chain.now() + life, file)


def claim(token: str, name: str, number: int) -> str | None:
    """Use a token up.

    Args:
        token: The token received.
        name: The profile asked for.
        number: The version asked for.

    Returns:
        Who allowed the download, or None if the token is unknown, used,
        expired or for another file.

    Raises:
        redis.exceptions.RedisError: If Valkey is out of reach.
    """
    if not token or len(token) > MAX_TOKEN:
        return None
    # Read and deleted in one step: two requests cannot both have it.
    raw = get_redis().getdel(_key(token))
    if raw is None:
        return None
    found = json.loads(raw)
    if (found["profile"], found["version"]) != (name, number):
        return None
    return str(found["actor"])


def fetched(
    session: Session, profile: CAProfile, file: ProfileFile, *, actor: str, allowed_by: str
) -> None:
    """Record that a file was fetched with a token; the caller commits.

    Args:
        session: The database session.
        profile: The profile.
        file: The file sent.
        actor: Who fetched it.
        allowed_by: Who allowed it, from :func:`claim`.
    """
    audit.record(
        session,
        actor=actor,
        action="ca-profile.download.use",
        target=target(profile),
        details={
            "version": file.version,
            "file_sha256": file.sha256,
            "allowed_by": allowed_by,
        },
    )
