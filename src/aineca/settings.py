# SPDX-License-Identifier: GPL-3.0-or-later
"""Settings that administrators change from the web pages (ADR 0031, ADR 0034).

What the server needs to start, and every secret, stays in the configuration
file (:mod:`aineca.config`).
"""

from __future__ import annotations

from typing import Any, Final

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from aineca import audit
from aineca.audit import personal
from aineca.models.settings import Setting

SELF_REGISTRATION: Final = "self_registration"
# The administrators' switch over setup links sent by e-mail to subscribers.
SETUP_BY_MAIL: Final = "setup_by_mail"
# The administrators' switch over the profiles that let officers approve their
# own requests: off, no profile does.
SELF_APPROVAL: Final = "self_approval"
# The SMTP server, when the configuration file names none: see aineca.mail.
MAIL_SERVER: Final = "mail_server"
# Written by the job worker, not by administrators: how the last message went.
MAIL_STATUS: Final = "mail_status"
# The last test message, and what became of it.
MAIL_TRIAL: Final = "mail_trial"

DEFAULTS: Final[dict[str, Any]] = {
    SELF_REGISTRATION: False,
    SETUP_BY_MAIL: False,
    SELF_APPROVAL: False,
    MAIL_SERVER: None,
    MAIL_STATUS: None,
    MAIL_TRIAL: None,
}


def get(session: Session, key: str) -> Any:
    """Read a setting.

    Args:
        session: The database session.
        key: Its name, from :data:`DEFAULTS`.

    Returns:
        Its value, or its default.
    """
    found = session.get(Setting, key, populate_existing=True)
    return DEFAULTS[key] if found is None else found.value


def self_approval(session: Session) -> bool:
    """Whether administrators let profiles allow officers to approve their own requests.

    Args:
        session: The database session.

    Returns:
        The administrators' switch; a profile's own choice counts only when on.
    """
    return bool(get(session, SELF_APPROVAL))


def put(session: Session, key: str, value: Any) -> None:
    """Write a setting, without an audit entry; the caller commits.

    Args:
        session: The database session.
        key: Its name, from :data:`DEFAULTS`.
        value: Its value.
    """
    if key not in DEFAULTS:
        raise KeyError(key)
    query = insert(Setting).values(key=key, value=value)
    session.execute(
        query.on_conflict_do_update(
            index_elements=[Setting.key],
            set_={"value": query.excluded.value, "updated": query.excluded.updated},
        )
    )


def _details(session: Session, key: str, before: Any, after: Any) -> dict[str, Any]:
    details = {"before": before, "after": after}
    if key != MAIL_SERVER:
        return details
    # The mail server's login and sender may be a person's: kept apart.
    return personal.apart(session, "settings.change", details, user_id=None)


def change(session: Session, *, actor: str, key: str, value: Any) -> None:
    """Change a setting on behalf of an administrator; the caller commits.

    Args:
        session: The database session.
        actor: Who changes it.
        key: Its name.
        value: Its new value.
    """
    before = get(session, key)
    if before == value:
        return
    put(session, key, value)
    audit.record(
        session,
        actor=actor,
        action="settings.change",
        target=f"setting:{key}",
        details=_details(session, key, before, value),
    )
