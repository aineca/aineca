# SPDX-License-Identifier: GPL-3.0-or-later
"""Whether the database's schema is the one this version's code needs.

The package stops the services when migrations wait, and the web tier and the
worker refuse to start on another schema: code of one version never writes to
the tables of another (ADR 0014).
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Final

from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from alembic.script.revision import RevisionError
from sqlalchemy import Engine, create_engine, make_url
from sqlalchemy.exc import InterfaceError, OperationalError, SQLAlchemyError

from aineca.clitext import _
from aineca.paths import data_dir

#: Exit status of ``aineca-manage db status`` when migrations wait.
BEHIND: Final = 3
#: Exit status when the database comes from a later version than this one.
NEWER: Final = 4
#: PostgreSQL's SQLSTATE for a right the role lacks.
INSUFFICIENT_PRIVILEGE: Final = "42501"


@dataclass(frozen=True)
class Schema:
    """The database's revisions against this version's.

    Attributes:
        found: The revisions recorded in the database; empty without a schema.
        heads: The revisions this version's migrations end with.
        unknown: Those of ``found`` that this version's migrations do not know.
    """

    found: frozenset[str]
    heads: frozenset[str]
    unknown: frozenset[str]

    @property
    def status(self) -> int:
        """0 when current, :data:`NEWER` or :data:`BEHIND` otherwise."""
        if self.found == self.heads:
            return 0
        return NEWER if self.unknown else BEHIND

    def describe(self) -> str:
        """One line for an administrator, in the language of the commands.

        Returns:
            What the schema is, and what to do.
        """
        found = ", ".join(sorted(self.found)) or _("no schema")
        heads = ", ".join(sorted(self.heads))
        if self.status == 0:
            return _("the database is up to date ({heads})").format(heads=heads)
        if self.status == NEWER:
            return _(
                "the database is at {found}, from a later version of AINECA than this one "
                "({heads}): install that version again"
            ).format(found=found, heads=heads)
        return _(
            "the database is at {found}; this version needs {heads}: run aineca-manage db upgrade"
        ).format(found=found, heads=heads)


#: Seconds to wait for the database: less than systemd waits for a service to
#: start, and dpkg for the package's scripts. The URL's connect_timeout, or
#: PGCONNECT_TIMEOUT, may set another.
CONNECT_TIMEOUT: Final = 5


def connect(database_url: str) -> Engine:
    """An engine that does not wait long for a database out of reach.

    Args:
        database_url: The database.

    Returns:
        A new engine; the caller disposes of it.
    """
    # Only a positive number of seconds: libpq waits without end for 0.
    environment = os.environ.get("PGCONNECT_TIMEOUT", "")
    positive = environment.isdigit() and int(environment) > 0
    chosen = "connect_timeout" in make_url(database_url).query or positive
    timeout = {} if chosen else {"connect_timeout": CONNECT_TIMEOUT}
    return create_engine(database_url, connect_args=timeout)


def first_line(exc: Exception) -> str:
    """An error's first line: the rest is the statement, and a link.

    Args:
        exc: The error.

    Returns:
        The line, possibly empty.
    """
    return next(iter(str(exc).splitlines()), "")


def read(engine: Engine) -> Schema:
    """Compare the database's schema with this version's migrations.

    Args:
        engine: The database; any role that may read ``alembic_version``.

    Returns:
        The comparison.
    """
    script = ScriptDirectory(str(data_dir("migrations")))
    with engine.connect() as connection:
        found = frozenset(MigrationContext.configure(connection).get_current_heads())
    unknown = set()
    for revision in found:
        try:
            script.revision_map.get_revision(revision)
        except RevisionError:
            unknown.add(revision)
    return Schema(found, frozenset(script.get_heads()), frozenset(unknown))


def refuse_another_schema(name: str, database_url: str) -> None:
    """Stop a service before it starts on a schema of another version.

    A database out of reach is only logged, as at any other moment: the
    service says so on each request that needs it.

    Args:
        name: The service, for the message.
        database_url: Its database; nothing is checked when empty.

    Raises:
        SystemExit: If the schema is not the one this version needs.
    """
    if not database_url:
        return
    engine = connect(database_url)
    try:
        schema = read(engine)
    except (OperationalError, InterfaceError) as exc:
        logging.getLogger(__name__).warning(
            "%s: the database's schema could not be checked: %s", name, first_line(exc)
        )
        return
    except SQLAlchemyError as exc:
        # Reached, but refusing to say: no reason to believe the schema is right.
        hint = ""
        if getattr(getattr(exc, "orig", None), "sqlstate", "") == INSUFFICIENT_PRIVILEGE:
            hint = _("; aineca-manage db upgrade gives each role its rights")
        raise SystemExit(
            _("{name}: the database's schema could not be checked: {error}").format(
                name=name, error=first_line(exc)
            )
            + hint
        ) from None
    finally:
        engine.dispose()
    if schema.status:
        raise SystemExit(f"{name}: {schema.describe()}")
