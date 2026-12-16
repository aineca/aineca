# SPDX-License-Identifier: GPL-3.0-or-later
"""Jobs that write messages and send them (ADR 0031).

A job only receives a row's number. It reads the address from the database
and makes the link itself, so that neither goes through the queue.
"""

from __future__ import annotations

import logging
import smtplib
from typing import Final

from flask import current_app, url_for
from flask.ctx import RequestContext
from flask_babel import gettext as _
from sqlalchemy.orm import Session

from aineca import mail, settings, signup
from aineca.audit import chain
from aineca.auth import accounts, flows
from aineca.config import LANGUAGES
from aineca.db import get_engine
from aineca.models.auth import EmailConfirmation, User

log = logging.getLogger(__name__)

_SUBJECT_PREFIX: Final = "[AINECA] "


def _describe(error: OSError) -> str:
    """Name a failure without the addresses that SMTP errors quote."""
    code = getattr(error, "smtp_code", None)
    if code is None and isinstance(error, smtplib.SMTPRecipientsRefused):
        code = next(iter(error.recipients.values()), (None,))[0]
    return f"{type(error).__name__}{f' {code}' if code else ''}"


def _send(session: Session, to: str, subject: str, paragraphs: list[str]) -> None:
    """Send a message and remember how it went, for the settings page."""
    paragraphs.append(
        _("AINECA sent this message from %(url)s.", url=current_app.config["PUBLIC_URL"])
    )
    failure: OSError | None = None
    server = mail.server(session)
    session.commit()  # no transaction stays open while the server answers
    try:
        mail.send(server, to, _SUBJECT_PREFIX + subject, "\n\n".join(paragraphs) + "\n")
    except OSError as exc:
        failure = exc
    error = _describe(failure) if failure else ""
    settings.put(
        session,
        settings.MAIL_STATUS,
        {"at": chain.now().isoformat(), "ok": not error, "error": error},
    )
    session.commit()
    if failure:
        # Raised again without the original, whose text can quote the address.
        raise RuntimeError(f"message not sent: {error}") from None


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
            _send(session, row.email, subject, paragraphs)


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
            _send(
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


def trial(number: int, language: str) -> None:
    """Send a test message to an administrator.

    Args:
        number: The account's id.
        language: The language of the message.
    """
    with Session(get_engine(), expire_on_commit=False) as session:
        user = session.get(User, number)
        address = mail.normalise(user.email) if user is not None else None
        if address is None:
            return
        with _language(language):
            _send(
                session,
                address,
                _("Test message"),
                [_("If you can read this, AINECA can send e-mail.")],
            )
