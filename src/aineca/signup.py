# SPDX-License-Identifier: GPL-3.0-or-later
"""Self-registration of subscribers, and verified e-mail addresses (ADR 0031).

Both start with a message to an address, holding a link that works once. The
web tier only records who asked; the job worker makes the link's secret when
it sends the message, so that it is never stored nor queued.

Self-registration needs the administrators' switch, at least one profile that
a registration officer opened to it, and a working mail configuration. It only
gives the right to ask: an officer still approves every request.

A subscriber who never set their account up can also get its setup link by
e-mail (ADR 0044), when administrators allow it: from whoever creates the
account, or later from the portal, which answers the same for every address.
"""

from __future__ import annotations

import datetime
import hashlib
import secrets
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Final

from flask import current_app
from redis.exceptions import RedisError
from rq import Retry
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from aineca import audit, mail, officers, settings, subscribers
from aineca.audit import chain, personal
from aineca.auth import accounts
from aineca.auth.roles import SUBSCRIBER
from aineca.jobs import get_queue, worker_running
from aineca.models.auth import EmailConfirmation, User
from aineca.models.pki import Profile
from aineca.profiles import store

LINK_HOURS: Final = 24
# Messages to one address, per hour.
ADDRESS_LIMIT: Final = 3
# A setup link sent by e-mail works for a shorter time than one handed over.
SETUP_LINK_HOURS: Final = 24
# Setup links sent to one account, per day.
ACCOUNT_LIMIT: Final = 3
# What a message is for (EmailConfirmation.purpose).
ADDRESS: Final = "address"
SETUP: Final = "setup"
# A self-registration asked again, turned into a setup link: it does not
# depend on the administrators' switch over setup links by e-mail.
RESUME: Final = "resume"
LINKS: Final = (SETUP, RESUME)
SETUP_ACTION: Final = "user.setup-link.mail"
# Days before the trace of a message is deleted.
KEPT_DAYS: Final = 2
DELIVER_JOB: Final = "aineca.jobs.mail.deliver"
NOTICE_JOB: Final = "aineca.jobs.mail.notice"
RESET_JOB: Final = "aineca.jobs.mail.reset_notice"
TRIAL_JOB: Final = "aineca.jobs.mail.trial"
# A server may ask to come back later (greylisting).
_RETRY_AFTER: Final = [60, 300, 900]


class SignupError(ValueError):
    """Raised for a request that is refused; ``code`` names the reason."""

    def __init__(self, code: str, message: str) -> None:
        """Create the error.

        Args:
            code: A short reason, such as ``address``.
            message: The explanation, in English.
        """
        super().__init__(message)
        self.code = code


# Who may register, and under what ----------------------------------------------------


def open_profiles(session: Session) -> list[Profile]:
    """The profiles that people who register by themselves may use.

    Args:
        session: The database session.

    Returns:
        The active profiles opened to self-registration, by name.
    """
    query = select(Profile).where(Profile.self_registration, Profile.active)
    return list(session.scalars(query.order_by(Profile.name)))


def is_open(session: Session) -> bool:
    """Whether anyone may register now.

    Args:
        session: The database session.

    Returns:
        True if AINECA sends e-mail, administrators allow it and a profile is
        open to it.
    """
    return (
        mail.ready(session)
        and bool(settings.get(session, settings.SELF_REGISTRATION))
        and bool(open_profiles(session))
    )


def setup_by_mail(session: Session) -> bool:
    """Whether setup links may go to subscribers by e-mail now.

    Args:
        session: The database session.

    Returns:
        True if AINECA sends e-mail and administrators allow it.
    """
    return mail.ready(session) and bool(settings.get(session, settings.SETUP_BY_MAIL))


def allow_setup_by_mail(session: Session, *, actor: str, value: bool) -> None:
    """Turn the administrators' switch over setup links sent by e-mail; the caller commits.

    Args:
        session: The database session.
        actor: Who turns it.
        value: Whether setup links may go to subscribers by e-mail.

    Raises:
        SignupError: If AINECA cannot send messages.
    """
    if value and not mail.ready(session):
        raise SignupError("mail", "setup links by e-mail need outgoing e-mail: set it up first")
    settings.change(session, actor=actor, key=settings.SETUP_BY_MAIL, value=value)


def allow(session: Session, *, actor: str, value: bool) -> None:
    """Turn the administrators' switch; the caller commits.

    Args:
        session: The database session.
        actor: Who turns it.
        value: Whether self-registration is allowed at all.

    Raises:
        SignupError: If AINECA cannot send messages.
    """
    if value and not mail.ready(session):
        raise SignupError("mail", "self-registration needs outgoing e-mail: set it up first")
    settings.change(session, actor=actor, key=settings.SELF_REGISTRATION, value=value)


def set_profiles(session: Session, officer: User, *, actor: str, names: Iterable[str]) -> None:
    """Choose which of an officer's profiles are open to self-registration.

    Profiles the officer is not attached to stay as they are. Accounts that
    registered already keep theirs.

    Args:
        session: The database session; the caller commits.
        officer: The registration officer.
        actor: The same, for the audit log.
        names: The profiles to open; the officer's others are closed.

    Raises:
        SignupError: If a profile is not one of the officer's.
    """
    mine = officers.profiles_of(session, officer)
    wanted = set(names)
    strangers = wanted - {profile.name for profile in mine}
    if strangers:
        raise SignupError("profile", f"not one of your profiles: {', '.join(sorted(strangers))}")
    # Locked, in one order, and read again: a change made meanwhile is seen.
    for profile in sorted(mine, key=lambda p: p.id):
        session.refresh(profile, with_for_update=True)
    still = {profile.id for profile in officers.profiles_of(session, officer)}
    gone = wanted & {profile.name for profile in mine if profile.id not in still}
    if gone:
        raise SignupError("profile", f"not one of your profiles: {', '.join(sorted(gone))}")
    for profile in sorted(mine, key=lambda p: p.id):
        if profile.id not in still:
            continue
        value = profile.name in wanted
        if profile.self_registration == value:
            continue
        profile.self_registration = value
        audit.record(
            session,
            actor=actor,
            action=f"profile.self-registration.{'allow' if value else 'withdraw'}",
            target=store.target(profile),
        )
    session.flush()


# Messages ----------------------------------------------------------------------------


def _need_worker() -> None:
    """Refuse to promise a message that nothing would send."""
    try:
        running = worker_running()
    except RedisError as exc:
        current_app.logger.exception("the job queue is out of reach")
        raise SignupError("queue", "the job queue is out of reach") from exc
    if not running:
        current_app.logger.error("no message can be sent: aineca-worker is not running")
        raise SignupError("worker", "aineca-worker is not running")


def _queue(job: str, *args: int | str, again: bool = True) -> None:
    try:
        get_queue().enqueue(
            job,
            *args,
            # Longer than a server that does not answer on several addresses.
            job_timeout=120,
            result_ttl=0,
            failure_ttl=86400,
            retry=Retry(max=len(_RETRY_AFTER), interval=_RETRY_AFTER) if again else None,
        )
    except RedisError as exc:
        current_app.logger.exception("the job queue is out of reach")
        raise SignupError("queue", "the job queue is out of reach") from exc


def queue_job(job: str, *args: int | str) -> None:
    """Queue a message for the job worker, tried again if the server asks.

    Args:
        job: The job's dotted name, on the worker's allow-list.
        *args: Its arguments: numbers and short texts only.

    Raises:
        SignupError: If the queue is out of reach.
    """
    _queue(job, *args)


def _ask(
    session: Session,
    email: str,
    language: str,
    user: User | None,
    *,
    purpose: str = ADDRESS,
    actor: str = "",
) -> bool:
    """Record a message to send, and queue it.

    Returns:
        False if the address was written to too often lately.
    """
    now = chain.now()
    session.execute(
        delete(EmailConfirmation).where(
            EmailConfirmation.created < now - datetime.timedelta(days=KEPT_DAYS)
        )
    )
    lately = select(func.count()).where(
        EmailConfirmation.email == email,
        ~EmailConfirmation.failed,
        EmailConfirmation.created > now - datetime.timedelta(hours=1),
    )
    if (session.scalar(lately) or 0) >= ADDRESS_LIMIT:
        return False
    row = EmailConfirmation(
        user_id=user.id if user else None,
        email=email,
        previous="",
        language=language,
        purpose=purpose,
        actor=actor,
    )
    session.add(row)
    session.commit()
    _queue(DELIVER_JOB, row.id)
    return True


def _address(typed: str) -> str:
    email = mail.normalise(typed)
    if email is None:
        raise SignupError("address", "this is not an e-mail address")
    return email


def ask_registration(session: Session, *, email: str, language: str, actor: str = "") -> None:
    """Send a registration link to an address.

    The answer is the same whether or not an account has this address, or it
    was written to too often: only its owner learns more, from the message.

    Args:
        session: The database session; this commits.
        email: The address typed.
        language: The language of the message.
        actor: Who asks, for the audit entry if a setup link is sent.

    Raises:
        SignupError: If registration is closed, the address is not one, or the
            message cannot be queued.
    """
    if not is_open(session):
        raise SignupError("closed", "self-registration is closed")
    address = _address(email)
    _need_worker()
    _ask(session, address, language, None, actor=actor)


def ask_setup(session: Session, *, email: str, language: str, actor: str) -> None:
    """Send a new setup link to the subscriber who waits for one at an address.

    The answer is the same whether or not such an account exists, or the
    address or the account was written to too often: the job worker decides,
    and only the address's owner learns more, from the message.

    Args:
        session: The database session; this commits.
        email: The address typed.
        language: The language of the message.
        actor: Who asks, for the audit entry if a link is sent.

    Raises:
        SignupError: If setup links do not go by e-mail, the address is not
            one, or the message cannot be queued.
    """
    if not setup_by_mail(session):
        raise SignupError("closed", "setup links are not sent by e-mail")
    address = _address(email)
    _need_worker()
    _ask(session, address, language, None, purpose=SETUP, actor=actor)


@dataclass(frozen=True)
class Setup:
    """How a new account's setup link reaches its owner."""

    #: A link's secret to hand over, or None when it went by e-mail.
    secret: str | None
    #: The address the link went to.
    sent_to: str | None = None
    #: E-mail was asked for, but the message could not be queued: the
    #: account exists, without a link that works.
    unsent: bool = False


def give_setup_link(
    session: Session, user: User, secret: str, *, send: bool, actor: str, language: str
) -> Setup:
    """Commit a new account, with its setup link handed over or sent by e-mail.

    Sent, nobody else gets a link that works: the one made with the account
    is withdrawn, and the job worker makes the one it sends. When the
    message cannot be queued once the account is committed, the account
    stays without a working link: its owner asks for one from the portal,
    or whoever created it resets it to hand one over.

    Args:
        session: The database session, holding the account just created.
        user: The account.
        secret: The setup link's secret made with it.
        send: Whether to send it by e-mail.
        actor: Who creates it.
        language: The language of the message.

    Returns:
        What to tell whoever created the account.

    Raises:
        SignupError: Before anything is committed, if setup links do not go
            by e-mail, the account is not only a subscriber's, it has no
            address, or nothing can be sent.
    """
    if not send:
        session.commit()
        return Setup(secret)
    if not setup_by_mail(session):
        raise SignupError("closed", "setup links are not sent by e-mail")
    if not subscribers.manageable(user):
        raise SignupError("roles", "only a subscriber's setup link goes by e-mail")
    address = mail.normalise(user.email) if user.email else None
    if address is None:
        raise SignupError("address", "type the address to send the setup link to")
    _need_worker()
    user.setup_by_mail = True
    user.setup_hash = None
    user.setup_expires = None
    try:
        asked = _ask(session, address, language, user, purpose=SETUP, actor=actor)
    except SignupError:
        # Committed, not queued: _queue() logged why.
        audit.record(
            session,
            actor=actor,
            action=SETUP_ACTION,
            target=accounts.target(user),
            outcome="failed",
            details=personal.apart(
                session,
                SETUP_ACTION,
                {"email": address, "reason": "the job queue is out of reach"},
                user_id=user.id,
            ),
        )
        session.commit()
        return Setup(None, unsent=True)
    if not asked:
        raise SignupError("often", "too many messages to this address: try again in an hour")
    return Setup(None, sent_to=address)


def ask_change(session: Session, user: User, *, email: str, language: str) -> str:
    """Send a link to the address that an account's owner wants to use.

    Args:
        session: The database session; this commits.
        user: The account.
        email: The address typed, which may be the present one.
        language: The language of the message.

    Returns:
        The address written to.

    Raises:
        SignupError: If nothing can be sent.
    """
    if not mail.ready(session):
        raise SignupError("mail", "AINECA does not send e-mail")
    address = _address(email)
    if address == user.email and user.email_verified is not None:
        raise SignupError("same", "this address is confirmed already")
    _need_worker()
    if not _ask(session, address, language, user):
        raise SignupError("often", "too many messages to this address: try again in an hour")
    return address


def find(session: Session, secret: str, user: User | None = None) -> EmailConfirmation | None:
    """What a link was made for.

    Args:
        session: The database session.
        secret: The secret from the link.
        user: The signed-in account, for a change of address.

    Returns:
        The confirmation, or None if the link is unknown, used, expired or
        another account's.
    """
    if not secret or len(secret) > accounts.MAX_SECRET_LENGTH:
        return None
    digest = hashlib.sha256(secret.encode()).digest()
    found = session.scalars(
        select(EmailConfirmation)
        .where(EmailConfirmation.secret_hash == digest)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if (
        found is None
        or found.used is not None
        or found.expires is None
        or found.expires <= chain.now()
        or found.user_id != (user.id if user else None)
    ):
        return None
    return found


def new_secret(confirmation: EmailConfirmation) -> str:
    """Make a link's secret, when the worker sends it; the caller commits.

    Args:
        confirmation: What the link is for.

    Returns:
        The secret; only its hash is kept.
    """
    secret = secrets.token_urlsafe(32)
    confirmation.secret_hash = hashlib.sha256(secret.encode()).digest()
    confirmation.expires = chain.now() + datetime.timedelta(hours=LINK_HOURS)
    return secret


def accounts_at(session: Session, email: str) -> list[User]:
    """The accounts with this address, whether checked or not.

    Args:
        session: The database session.
        email: The address, from :func:`aineca.mail.normalise`.

    Returns:
        The accounts.
    """
    return list(session.scalars(select(User).where(func.lower(User.email) == email)))


def unfinished(users: Iterable[User], *, by_mail: bool = False) -> User | None:
    """The subscriber's account that waits to be set up, and may get its link by e-mail.

    Sending a new setup link is safe only to an account never set up. After a
    reset, a setup link would let whoever reads the mailbox take over an
    account in use: officers give that one themselves.

    Args:
        users: The accounts with an address.
        by_mail: Whether administrators let setup links go by e-mail: then an
            account whose creator chose to send its link there counts too,
            besides one whose owner registered by themselves.

    Returns:
        The account, or None.
    """
    for user in users:
        if (
            user.active
            and (user.email_verified is not None or (by_mail and user.setup_by_mail))
            and user.last_login is None
            and not user.password_hash
            and subscribers.manageable(user)
        ):
            return user
    return None


def setup_links_sent(session: Session, user: User, *, but: int) -> int:
    """How many setup links went to an account by e-mail in the last day.

    A link counts once made, unless sending it failed and was not tried again.

    Args:
        session: The database session.
        user: The account.
        but: The message being written, which does not count.

    Returns:
        The number.
    """
    since = chain.now() - datetime.timedelta(days=1)
    return int(
        session.scalar(
            select(func.count()).where(
                EmailConfirmation.purpose.in_(LINKS),
                EmailConfirmation.user_id == user.id,
                EmailConfirmation.used.is_not(None),
                ~EmailConfirmation.failed,
                EmailConfirmation.id != but,
                EmailConfirmation.created > since,
            )
        )
        or 0
    )


# Finishing ---------------------------------------------------------------------------


def register(
    session: Session,
    confirmation: EmailConfirmation,
    *,
    actor: str,
    username: str,
    display_name: str,
    profile: str,
) -> str:
    """Create the account of someone who proved they read their address.

    They get the one profile they chose, among those open to self-registration.

    Args:
        session: The database session; the caller commits.
        confirmation: From :func:`find`.
        actor: Who registers.
        username: The user name they chose.
        display_name: Their name.
        profile: The profile they chose.

    Returns:
        The setup link's secret, to go on with the password and second factor.

    Raises:
        SignupError: If registration closed meanwhile, an account has the
            address by now, or the profile is not open to them.
        AccountError: If the user name is refused.
    """
    if not is_open(session):
        raise SignupError("closed", "self-registration is closed")
    # Locked: an officer who closes it meanwhile waits, or is seen.
    found = session.scalar(
        select(Profile)
        .where(Profile.name == profile, Profile.self_registration, Profile.active)
        .with_for_update()
    )
    if found is None:
        raise SignupError("profile", "choose one of the profiles open to self-registration")
    if accounts_at(session, confirmation.email):
        raise SignupError("known", "an account has this address")
    user, secret = accounts.create(
        session, actor=actor, username=username, roles=[SUBSCRIBER], display_name=display_name
    )
    # The link goes on in the browser that followed the one mailed: it came by e-mail.
    user.setup_by_hand = False
    accounts.confirm_email(session, user, actor=actor, email=confirmation.email)
    subscribers.set_profiles(
        session,
        user,
        actor=actor,
        names=[found.name],
        officer=subscribers.UNLIMITED,
    )
    confirmation.used = chain.now()
    return secret


def change_address(session: Session, confirmation: EmailConfirmation, user: User) -> None:
    """Give an account the address its owner proved to read, and tell the old one.

    Args:
        session: The database session; this commits.
        confirmation: From :func:`find`.
        user: The account.

    Raises:
        AccountError: If another account has confirmed the address meanwhile;
            nothing is committed then.
    """
    confirmation.previous = user.email if user.email != confirmation.email else ""
    confirmation.used = chain.now()
    accounts.confirm_email(session, user, actor=user.username, email=confirmation.email)
    session.commit()
    if confirmation.previous and mail.ready(session):
        try:
            _queue(NOTICE_JOB, confirmation.id)
        except SignupError:
            # The change stands; _queue() logged why nobody was told.
            return


def tell_reset(session: Session, user: User, *, language: str) -> None:
    """Tell the owner of an account, at the last address they confirmed, of a reset.

    That address is kept even if someone else typed another one since.
    Nothing is sent when AINECA sends no e-mail or no address was ever
    confirmed; the reset stands either way.

    Args:
        session: The database session, after the reset was committed.
        user: The subscriber.
        language: The language of the message.
    """
    if not user.confirmed_email or not mail.ready(session):
        return
    try:
        _queue(RESET_JOB, user.id, language)
    except SignupError:
        return  # _queue() logged why nobody was told


def send_trial(session: Session, *, email: str, language: str) -> None:
    """Queue a test message; its outcome goes to the ``mail_trial`` setting.

    Args:
        session: The database session; this commits.
        email: Where to send it, as an administrator typed it.
        language: The language of the message.

    Raises:
        SignupError: If nothing can be sent.
    """
    server = mail.server(session)
    if server is None or not mail.ready(session):
        raise SignupError("mail", "AINECA does not send e-mail")
    address = _address(email)
    _need_worker()
    asked = {
        "id": secrets.token_hex(8),
        "to": address,
        "language": language,
        # What the administrator sees: the worker may have read an older file.
        "server": asdict(server),
        "at": chain.now().isoformat(),
        "outcome": None,
    }
    settings.put(session, settings.MAIL_TRIAL, asked)
    session.commit()
    _queue(TRIAL_JOB, str(asked["id"]), again=False)
