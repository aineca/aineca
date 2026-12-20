# SPDX-License-Identifier: GPL-3.0-or-later
"""Jobs that write messages and send them (ADR 0031).

A job only receives a row's number. It reads the address from the database
and makes the link itself, so that neither goes through the queue.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from typing import Any, Final

from flask import current_app, url_for
from flask_babel import gettext as _
from flask_babel import refresh
from rq.timeouts import JobTimeoutException
from sqlalchemy.orm import Session

from aineca import audit, discussion, dual, mail, nominations, settings, signup
from aineca.audit import chain, personal
from aineca.auth import accounts, flows
from aineca.config import LANGUAGES
from aineca.db import get_engine
from aineca.jobs import get_redis
from aineca.models.audit import AuditEntry
from aineca.models.auth import EmailConfirmation, User
from aineca.models.ra import Proposal, RequestMessage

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


def _signature() -> str:
    return str(_("AINECA sent this message from %(url)s.", url=current_app.config["PUBLIC_URL"]))


def _send(
    session: Session, to: str, subject: str, paragraphs: list[str], *, signed: bool = True
) -> Exception | None:
    """Send a message and remember how it went, for the settings page.

    Args:
        session: The database session.
        to: The address.
        subject: The subject, without the prefix.
        paragraphs: The text.
        signed: Whether to add where it comes from, in the current language.

    Returns:
        Why it was not sent, or None.
    """
    if signed:
        paragraphs.append(_signature())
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


# What a message says, and the account a setup link in it opens, if any.
_Message = tuple[str, list[str], User | None]


def deliver(number: int) -> None:
    """Send the link that proves someone reads an address, or a setup link.

    Args:
        number: The confirmation's id.
    """
    with Session(get_engine(), expire_on_commit=False) as session:
        row = session.get(EmailConfirmation, number, with_for_update=True)
        # A setup link whose sending failed is made again when the queue retries.
        again = row is not None and row.purpose in signup.LINKS and row.failed
        if row is None or (row.used is not None and not again):
            log.warning("confirmation %s is not waiting for a message", number)
            return
        user = session.get(User, row.user_id) if row.user_id else None
        with _language(row.language):
            message: _Message | None
            if row.purpose in signup.LINKS:
                message = _setup(session, row, user)
            elif user is not None:
                message = _change(row, user)
            else:
                message = _registration(session, row)
            if message is None:
                session.commit()
                return
            subject, paragraphs, account = message
            # Before sending: a link that arrives must work.
            session.commit()
            failure = _send(session, row.email, subject, paragraphs)
        row.failed = failure is not None
        if account is not None and failure is not None:
            _record_setup(session, row, account, "failed")
        session.commit()
        _retry_if(failure)


def _record_setup(
    session: Session, row: EmailConfirmation, account: User, outcome: str, reason: str = ""
) -> None:
    """Record a setup link sent to an account, or not, without the address in the chain."""
    details: dict[str, str] = {"email": row.email}
    if reason:
        details["reason"] = reason
    audit.record(
        session,
        actor=row.actor or "aineca-worker",
        action=signup.SETUP_ACTION,
        target=accounts.target(account),
        outcome=outcome,
        details=personal.apart(session, signup.SETUP_ACTION, details, user_id=account.id),
    )


def _setup(session: Session, row: EmailConfirmation, user: User | None) -> _Message | None:
    """A new setup link for the subscriber who waits for one at the address.

    Nothing is sent when no such account has the address, or it got enough
    links today: the portal answered the same anyway.
    """
    by_mail = signup.setup_by_mail(session)
    if row.purpose == signup.SETUP and not by_mail:
        # Turned off since it was asked for.
        log.info("setup link %s: setup links no longer go by e-mail", row.id)
        if user is not None:
            _record_setup(session, row, user, "refused", "setup links do not go by e-mail")
        return None
    if user is not None:
        # Asked by whoever created the account, or sent again: the address must
        # still be its, and administrators may have stopped such links meanwhile.
        session.refresh(user, with_for_update=True)
        same = mail.normalise(user.email) == row.email if user.email else False
        waiting = signup.unfinished([user], by_mail=by_mail) if same else None
        if waiting is None:
            _record_setup(session, row, user, "refused", "the account no longer waits for it")
            return None
    else:
        waiting = signup.unfinished(signup.accounts_at(session, row.email), by_mail=by_mail)
    if waiting is None:
        log.info("setup link %s: no account waits for it at this address", row.id)
        return None
    return _setup_message(session, row, waiting, by_mail=by_mail)


def _setup_message(
    session: Session, row: EmailConfirmation, waiting: User, *, by_mail: bool, subject: str = ""
) -> _Message | None:
    """Make a new setup link for an account, recorded before it is sent."""
    # Held until the commit: two messages for one account count one after the
    # other, and a change made meanwhile is seen.
    session.refresh(waiting, with_for_update=True)
    same = mail.normalise(waiting.email) == row.email if waiting.email else False
    if not same or signup.unfinished([waiting], by_mail=by_mail) is None:
        _record_setup(session, row, waiting, "refused", "the account no longer waits for it")
        return None
    if accounts.handed_over(waiting):
        _record_setup(session, row, waiting, "refused", "a link handed over still works")
        return None
    if signup.setup_links_sent(session, waiting, but=row.id) >= signup.ACCOUNT_LIMIT:
        log.info("setup link not sent: the account %s got enough today", waiting.username)
        _record_setup(session, row, waiting, "refused", "three setup links in a day")
        return None
    if row.purpose == signup.ADDRESS:
        row.purpose = signup.RESUME
    row.user_id = waiting.id
    # Made: it counts, and is not made again unless sending it fails.
    row.used = chain.now()
    secret = accounts.new_setup_secret(waiting, hours=signup.SETUP_LINK_HOURS, by_hand=False)
    _record_setup(session, row, waiting, "requested")
    return (
        subject or _("Set up your account"),
        [
            _(
                "Your account %(name)s is waiting for its password and second factor. "
                "Choose them from this link:",
                name=waiting.username,
            ),
            flows.setup_link(secret),
            _("It works once, for %(hours)d hours.", hours=signup.SETUP_LINK_HOURS),
            _(
                "If you did not ask for this, ignore this message: nothing happens. "
                "A new link replaces this one."
            ),
        ],
        waiting,
    )


@contextmanager
def _language(language: str) -> Iterator[None]:
    """A request in the recipient's language, for translations and addresses.

    The application context may be the caller's, where Flask-Babel keeps the
    language it chose: it chooses again on the way in and out.
    """
    chosen = language if language in LANGUAGES else LANGUAGES[0]
    with current_app.test_request_context(f"/?lang={chosen}"):
        refresh()
        try:
            yield
        finally:
            refresh()


def _change(row: EmailConfirmation, user: User) -> _Message:
    link = _link("account.email_confirm", signup.new_secret(row))
    return (
        _("Confirm your e-mail address"),
        [
            _(
                "The account %(name)s wants to use this address. To confirm, open this link, "
                "signed in to that account:",
                name=user.username,
            ),
            link,
            _("It works once, for %(hours)d hours.", hours=signup.LINK_HOURS),
            _("If you did not ask for this, ignore this message: nothing changes."),
        ],
        None,
    )


def _registration(session: Session, row: EmailConfirmation) -> _Message | None:
    ignore = _("If you did not ask for this, ignore this message: nothing happens.")
    known = signup.accounts_at(session, row.email)
    if not known:
        return (
            _("Create your account"),
            [
                _("To create your account, open this link:"),
                _link("signup.register", signup.new_secret(row)),
                _("It works once, for %(hours)d hours.", hours=signup.LINK_HOURS),
                ignore,
            ],
            None,
        )
    waiting = signup.unfinished(known, by_mail=signup.setup_by_mail(session))
    if waiting is None:
        return (
            _("You already have an account"),
            [
                _(
                    "Someone asked to create an account with this address, but an account has it "
                    "already. Sign in to that account. If you cannot, ask the registration "
                    "authority of your organisation."
                ),
                ignore,
            ],
            None,
        )
    return _setup_message(
        session,
        row,
        waiting,
        by_mail=signup.setup_by_mail(session),
        subject=_("Finish creating your account"),
    )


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


# How long a sent notice is remembered, so that a retry does not send it again.
NOTICE_KEPT: Final = 86400


def message_notice(number: int, language: str) -> None:
    """Tell who reads a request that a message was written there, without its text.

    Args:
        number: The message's id.
        language: The language of the notice: the writer's.
    """
    with Session(get_engine(), expire_on_commit=False) as session:
        message = session.get(RequestMessage, number)
        if message is None:
            return
        failures: list[Exception] = []
        for user, author in discussion.recipients(session, message):
            address = mail.normalise(user.email) if user.email_verified and user.email else None
            if address is None:
                continue
            # Marked once sent: a retry tells only those it missed.
            key = f"aineca:message-notice:{message.id}:{user.id}"
            if get_redis().exists(key):
                continue
            endpoint = "my.show_request" if author else "ra.show_request"
            with _language(language):
                failure = _send(
                    session,
                    address,
                    _("New message on request %(number)s", number=message.request_id),
                    [
                        _(
                            "A message was written on the certificate request %(number)s. "
                            "Sign in to read it:",
                            number=message.request_id,
                        ),
                        _page(endpoint, number=message.request_id),
                        _("AINECA never copies the messages into e-mail."),
                    ],
                )
            if failure is None:
                get_redis().set(key, "1", ex=NOTICE_KEPT)
            else:
                failures.append(failure)
        _retry_if(failures[0] if failures else None)


def ca_admin_notice(seq: int, digest: str) -> None:
    """Tell the CA administrators that one is proposed, named or reset (A2-H3).

    In English and French, short; once to each, even when tried again.

    Args:
        seq: The audit entry's number.
        digest: Its hash, in hexadecimal: a notice about another entry is dropped.
    """
    with Session(get_engine(), expire_on_commit=False) as session:
        entry = nominations.told(session, seq, digest)
        if entry is None:
            return
        texts = {}
        for language in LANGUAGES:
            with _language(language):
                subject, paragraphs = _ca_admin_text(session, entry)
                texts[language] = (subject, [*paragraphs, _signature()])
        subject = " / ".join(texts[language][0] for language in LANGUAGES)
        body = [p for language in LANGUAGES for p in [*texts[language][1], "—"]][:-1]
        failures: list[Exception] = []
        for user in nominations.ca_administrators(session):
            address = mail.normalise(user.email) if user.email_verified and user.email else None
            if address is None:
                continue
            key = f"aineca:ca-admin-notice:{seq}:{user.id}"
            if get_redis().exists(key):
                continue
            failure = _send(session, address, subject, list(body), signed=False)
            if failure is None:
                get_redis().set(key, "1", ex=NOTICE_KEPT)
            else:
                failures.append(failure)
        _retry_if(failures[0] if failures else None)


def _ca_admin_text(session: Session, entry: AuditEntry) -> tuple[str, list[str]]:
    """The subject and text of a notice, in the current language."""
    details = entry.details if isinstance(entry.details, dict) else {}
    name = entry.target.removeprefix("user:")
    by = dual.holder(session, entry)
    check = _("If you did not expect it, check it with them at once, by other means than AINECA:")
    link = _page("ca.proposals")
    if entry.action == dual.PROPOSE:
        what = (
            _("%(by)s proposes to make the account %(name)s a CA administrator.", by=by, name=name)
            if details.get("kind") == dual.GIVE_CA
            else _("%(by)s proposes to reset the CA administrator %(name)s.", by=by, name=name)
        )
        return _("Proposed: CA administrator %(name)s", name=name), [
            what,
            _("It waits for the agreement of another CA administrator."),
            check,
            link,
        ]
    number = details.get("proposal")
    proposal = session.get(Proposal, number) if type(number) is int else None
    how = (
        _(
            "Proposed by %(by)s, agreed to by %(agreed)s.",
            by=proposal.proposed_by.username,
            agreed=proposal.decided_by.username if proposal.decided_by else "",
        )
        if proposal is not None
        else _("Done on the server, by %(actor)s.", actor=entry.actor)
    )
    if details.get("ca_admin") == "reset":
        return _("Reset: CA administrator %(name)s", name=name), [
            _(
                "The password and second factors of the CA administrator %(name)s were "
                "removed, and a setup link given to %(by)s.",
                name=name,
                by=by,
            ),
            how,
            check,
            link,
        ]
    return _("New CA administrator: %(name)s", name=name), [
        _("The account %(name)s is now a CA administrator.", name=name),
        how,
        check,
        link,
    ]


def _page(endpoint: str, **values: Any) -> str:
    return f"{current_app.config['PUBLIC_URL'].rstrip('/')}{url_for(endpoint, **values)}"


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
