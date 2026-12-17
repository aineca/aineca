# SPDX-License-Identifier: GPL-3.0-or-later
"""Jobs that write messages and send them (ADR 0031).

A job only receives a row's number. It reads the address from the database
and makes the link itself, so that neither goes through the queue.
"""

from __future__ import annotations

import logging
from dataclasses import asdict
from typing import Any, Final

from flask import current_app, url_for
from flask.ctx import RequestContext
from flask_babel import gettext as _
from rq.timeouts import JobTimeoutException
from sqlalchemy.orm import Session

from aineca import mail, settings, signup
from aineca.audit import chain
from aineca.auth import accounts, flows
from aineca.config import LANGUAGES
from aineca.db import get_engine
from aineca.models.auth import EmailConfirmation, User

log = logging.getLogger(__name__)

_SUBJECT_PREFIX: Final = "[AINECA] "


class MessageNotSentError(RuntimeError):
    """Raised so that the queue tries again; it quotes no address."""


def outcome(
    server: mail.Server | None, error: Exception | None, *, words: bool = False
) -> dict[str, Any]:
    """Describe how a message went, for the settings page.

    Args:
        server: The server used.
        error: What :func:`aineca.mail.send` raised, or None.
        words: Whether to keep the server's own words, which can quote the
            recipient's address.

    Returns:
        What to store; :mod:`aineca.blueprints._mail_labels` explains it.
    """
    found: dict[str, Any] = {"at": chain.now().isoformat(), "ok": error is None}
    if error is not None:
        code, detail, reply = mail.diagnose(error)
        found |= {
            "code": code,
            "detail": reply if words else detail,
            "host": server.host if server else "",
            "port": server.port if server else 0,
        }
    return found


def _send(session: Session, to: str, subject: str, paragraphs: list[str]) -> Exception | None:
    """Send a message and remember how it went, for the settings page.

    Returns:
        Why it was not sent, or None.
    """
    paragraphs.append(
        _("AINECA sent this message from %(url)s.", url=current_app.config["PUBLIC_URL"])
    )
    failure: Exception | None = None
    server = mail.server(session)
    session.commit()  # no transaction stays open while the server answers
    try:
        mail.send(server, to, _SUBJECT_PREFIX + subject, "\n\n".join(paragraphs) + "\n")
    except (OSError, JobTimeoutException) as exc:
        failure = exc
    found = outcome(server, failure)
    settings.put(session, settings.MAIL_STATUS, found)
    session.commit()
    if failure is not None:
        log.warning(
            "message not sent through %s:%s: %s %s",
            found["host"],
            found["port"],
            type(failure).__name__,
            found["detail"],
        )
    return failure


def _retry_if(failure: Exception | None) -> None:
    if failure is not None:
        # Not the original, whose text can quote the address.
        raise MessageNotSentError(f"message not sent: {type(failure).__name__}") from None


def _link(endpoint: str, secret: str) -> str:
    return f"{current_app.config['PUBLIC_URL'].rstrip('/')}{url_for(endpoint, secret=secret)}"


def deliver(number: int) -> None:
    """Send the link that proves someone reads an address.

    Args:
        number: The confirmation's id.
    """
    with Session(get_engine(), expire_on_commit=False) as session:
        row = session.get(EmailConfirmation, number, with_for_update=True)
        if row is None or row.used is not None:
            log.warning("confirmation %s is not waiting for a message", number)
            return
        user = session.get(User, row.user_id) if row.user_id else None
        with _language(row.language):
            subject, paragraphs = (
                _change(row, user) if user is not None else _registration(session, row)
            )
            # Before sending: a link that arrives must work.
            session.commit()
            failure = _send(session, row.email, subject, paragraphs)
        row.failed = failure is not None
        session.commit()
        _retry_if(failure)


def _language(language: str) -> RequestContext:
    """A request in the recipient's language, for translations and addresses."""
    chosen = language if language in LANGUAGES else LANGUAGES[0]
    return current_app.test_request_context(f"/?lang={chosen}")


def _change(row: EmailConfirmation, user: User) -> tuple[str, list[str]]:
    link = _link("account.email_confirm", signup.new_secret(row))
    return _("Confirm your e-mail address"), [
        _(
            "The account %(name)s wants to use this address. To confirm, open this link, "
            "signed in to that account:",
            name=user.username,
        ),
        link,
        _("It works once, for %(hours)d hours.", hours=signup.LINK_HOURS),
        _("If you did not ask for this, ignore this message: nothing changes."),
    ]


def _registration(session: Session, row: EmailConfirmation) -> tuple[str, list[str]]:
    ignore = _("If you did not ask for this, ignore this message: nothing happens.")
    known = signup.accounts_at(session, row.email)
    if not known:
        return _("Create your account"), [
            _("To create your account, open this link:"),
            _link("signup.register", signup.new_secret(row)),
            _("It works once, for %(hours)d hours.", hours=signup.LINK_HOURS),
            ignore,
        ]
    waiting = signup.unfinished(known)
    if waiting is None:
        return _("You already have an account"), [
            _(
                "Someone asked to create an account with this address, but an account has it "
                "already. Sign in to that account. If you cannot, ask the registration "
                "authority of your organisation."
            ),
            ignore,
        ]
    secret = accounts.new_setup_secret(waiting)
    return _("Finish creating your account"), [
        _(
            "Your account %(name)s is waiting for its password and second factor. Choose them "
            "from this link:",
            name=waiting.username,
        ),
        flows.setup_link(secret),
        _("It works once, for %(hours)d hours.", hours=accounts.SETUP_HOURS),
        ignore,
    ]


def notice(number: int) -> None:
    """Tell an account's former address that it was replaced.

    Args:
        number: The confirmation's id.
    """
    with Session(get_engine(), expire_on_commit=False) as session:
        row = session.get(EmailConfirmation, number)
        user = session.get(User, row.user_id) if row is not None and row.user_id else None
        former = mail.normalise(row.previous) if row is not None else None
        if row is None or user is None or former is None:
            return
        with _language(row.language):
            failure = _send(
                session,
                former,
                _("Your e-mail address was changed"),
                [
                    _(
                        "The account %(name)s now uses another e-mail address. This one will "
                        "not receive its messages any more.",
                        name=user.username,
                    ),
                    _(
                        "If you did not make this change, tell your organisation's "
                        "administrators at once: someone else may be using your account."
                    ),
                ],
            )
        _retry_if(failure)


def reset_notice(user_id: int, language: str) -> None:
    """Tell the owner of an account, at the last address they confirmed, of a reset.

    Args:
        user_id: The subscriber's account.
        language: The language of the message.
    """
    with Session(get_engine(), expire_on_commit=False) as session:
        user = session.get(User, user_id)
        confirmed = user.confirmed_email if user is not None else None
        address = mail.normalise(confirmed) if confirmed else None
        if user is None or address is None:
            return
        with _language(language):
            failure = _send(
                session,
                address,
                _("Your account was reset"),
                [
                    _(
                        "An administrator or a registration officer removed the password and "
                        "second factors of the account %(name)s, and gave a setup link to "
                        "whoever asked for it.",
                        name=user.username,
                    ),
                    _(
                        "If you did not ask for this, tell your organisation's "
                        "administrators at once: someone else may be taking your account."
                    ),
                ],
            )
        _retry_if(failure)


def trial(identifier: str) -> None:
    """Send a test message, once: an administrator waits for the answer.

    Args:
        identifier: Which one; only the last asked for is sent.
    """
    with Session(get_engine(), expire_on_commit=False) as session:
        asked = settings.get(session, settings.MAIL_TRIAL)
        if asked is None or asked["id"] != identifier:
            return
        server = mail.server(session)
        failure: Exception | None
        if server is None or asdict(server) != asked["server"]:
            failure = mail.MailNotConfiguredError("not the server that the web pages show")
        else:
            with _language(asked["language"]):
                failure = _send(
                    session,
                    asked["to"],
                    _("Test message"),
                    [_("If you can read this, AINECA can send e-mail.")],
                )
        # The administrator typed the address: the server's words can quote it.
        found = outcome(server, failure, words=True)
        # Another server or another test may have been chosen meanwhile.
        if settings.get(session, settings.MAIL_TRIAL) == asked:
            settings.put(session, settings.MAIL_TRIAL, {**asked, "outcome": found})
            session.commit()
