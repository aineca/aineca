# SPDX-License-Identifier: GPL-3.0-or-later
"""Messages on a request, between its author and the registration authority (ADR 0045).

Only the request's author, the officers who see the request and the
administrators read and write them. A message is plain text, shown as
written and never interpreted. It can be written while the request is
still open, and is deleted 30 days after the request is issued, rejected
or withdrawn.

The audit chain records who wrote, when, and an HMAC-SHA256 of the text
under a key kept with the message: deleting the message leaves the digest
meaningless, as for other personal values (ADR 0019).
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import secrets
from typing import Final

from sqlalchemy import ColumnElement, and_, delete, exists, func, or_, select
from sqlalchemy.orm import Session

from aineca import audit, inputs, mail, registration, signup
from aineca.audit import chain
from aineca.auth.roles import ADMIN, RA, SUBSCRIBER
from aineca.models.auth import User, UserRole
from aineca.models.ra import Certificate, CertificateRequest, RequestMessage

# The most characters in a message.
MAX_LENGTH: Final = 2000
# Messages one account may write on one request, and in a day on all of them.
PER_REQUEST: Final = 20
PER_DAY: Final = 50
# Days a message is kept once its request is issued, rejected or withdrawn.
KEPT_DAYS: Final = 30
# Requests on which messages can still be written.
OPEN: Final = ("pending", "approved", "failed")
ACTION: Final = "request.message"
NOTICE_JOB: Final = "aineca.jobs.mail.message_notice"


class DiscussionError(ValueError):
    """Raised for a message that is refused; ``code`` names the reason."""

    def __init__(self, code: str, message: str) -> None:
        """Create the error.

        Args:
            code: A short reason, such as ``closed`` or ``often``.
            message: The explanation, in English.
        """
        super().__init__(message)
        self.code = code


# Who reads and writes ------------------------------------------------------------------


def is_author(user: User, request: CertificateRequest) -> bool:
    """Whether the account filed the request.

    Args:
        user: The account.
        request: The request.

    Returns:
        True for the request's author.
    """
    return request.requester_id == user.id


def is_officer(session: Session, user: User, request: CertificateRequest) -> bool:
    """Whether the account is a registration officer who sees the request.

    Args:
        session: The database session.
        user: The account.
        request: The request.

    Returns:
        True for an officer of its profile, or of every profile.
    """
    if RA not in user.role_names:
        return False
    return registration.find_request(session, request.id, user) is not None


def may_read(session: Session, user: User, request: CertificateRequest) -> bool:
    """Whether the account reads the request's messages.

    Args:
        session: The database session.
        user: The account.
        request: The request.

    Returns:
        True for its author, an officer who sees it, or an administrator.
    """
    if not user.active:
        return False
    return (
        is_author(user, request) or ADMIN in user.role_names or is_officer(session, user, request)
    )


def may_write(session: Session, user: User, request: CertificateRequest) -> bool:
    """Whether the account writes on the request, if it is still open.

    An author who is no longer a subscriber still reads, as they still see
    their requests, but writes no more.

    Args:
        session: The database session.
        user: The account.
        request: The request.

    Returns:
        True for its author while a subscriber, an officer who sees it, or
        an administrator.
    """
    if not user.active:
        return False
    if is_author(user, request) and SUBSCRIBER in user.role_names:
        return True
    return ADMIN in user.role_names or is_officer(session, user, request)


def find(session: Session, number: int, user: User) -> CertificateRequest | None:
    """A request whose messages the account reads.

    Args:
        session: The database session.
        number: The request's number, as typed or guessed.
        user: Who asks.

    Returns:
        The request, or None if it does not exist or is not theirs to read:
        both look the same.
    """
    found = session.get(CertificateRequest, number)
    if found is None or not may_read(session, user, found):
        return None
    return found


# Reading -------------------------------------------------------------------------------


def _expired() -> ColumnElement[bool]:
    """The requests closed for longer than :data:`KEPT_DAYS`, as an SQL condition."""
    before = chain.now() - datetime.timedelta(days=KEPT_DAYS)
    issued = exists().where(
        Certificate.request_id == CertificateRequest.id, Certificate.created < before
    )
    return or_(
        and_(CertificateRequest.status == "issued", issued),
        and_(
            CertificateRequest.status.in_(("rejected", "cancelled")),
            CertificateRequest.closed_at < before,
        ),
    )


def thread(session: Session, request: CertificateRequest) -> list[RequestMessage]:
    """The messages on a request, the first one first.

    Args:
        session: The database session.
        request: The request.

    Returns:
        The messages, none once they are past their time.
    """
    expired = session.scalar(
        select(func.count())
        .select_from(CertificateRequest)
        .where(CertificateRequest.id == request.id, _expired())
    )
    if expired:
        return []
    query = (
        select(RequestMessage)
        .where(RequestMessage.request_id == request.id)
        .order_by(RequestMessage.created, RequestMessage.id)
    )
    return list(session.scalars(query))


def digest(message: RequestMessage) -> str:
    """The HMAC of a message's text that the audit chain holds.

    Args:
        message: The message.

    Returns:
        HMAC-SHA256 in hexadecimal.
    """
    return hmac.new(message.mac_key, message.body.encode(), hashlib.sha256).hexdigest()


# Writing -------------------------------------------------------------------------------


def write(
    session: Session, request: CertificateRequest, author: User, *, actor: str, body: str
) -> RequestMessage:
    """Add a message to a request; the caller commits, then calls :func:`notify`.

    Args:
        session: The database session.
        request: The request.
        author: Who writes.
        actor: The same, for the audit chain.
        body: The text, as sent.

    Returns:
        The message.

    Raises:
        DiscussionError: If the account may not write, the request is
            closed, the text is refused or the account wrote too much.
    """
    if not may_write(session, author, request):
        raise DiscussionError("forbidden", "you may not write on this request")
    try:
        text = inputs.prose(body, MAX_LENGTH)
    except inputs.InputError as exc:
        raise DiscussionError("text", f"the message is refused: {exc}") from None
    if not text:
        raise DiscussionError("empty", "write something")
    # Held until the commit: two messages at once count one after the other.
    session.refresh(request, with_for_update=True)
    session.refresh(author, with_for_update=True)
    if request.status not in OPEN:
        raise DiscussionError("closed", f"the request is {request.status}")
    mine = RequestMessage.author_id == author.id
    on_this = session.scalar(
        select(func.count()).where(mine, RequestMessage.request_id == request.id)
    )
    if (on_this or 0) >= PER_REQUEST:
        raise DiscussionError("often", f"at most {PER_REQUEST} messages per request")
    since = chain.now() - datetime.timedelta(days=1)
    today = session.scalar(select(func.count()).where(mine, RequestMessage.created > since))
    if (today or 0) >= PER_DAY:
        raise DiscussionError("often", f"at most {PER_DAY} messages a day")
    message = RequestMessage(
        request_id=request.id,
        author_id=author.id,
        body=text,
        mac_key=secrets.token_bytes(32),
        created=chain.now(),
    )
    session.add(message)
    session.flush()
    audit.record(
        session,
        actor=actor,
        action=ACTION,
        target=registration.target(request),
        details={"message": message.id, "hmac_sha256": digest(message)},
    )
    return message


# Who is told ---------------------------------------------------------------------------


def _opens_own_pages(session: Session, user: User) -> bool:
    """Whether the account still opens its requests' pages: a subscriber, or a holder."""
    if SUBSCRIBER in user.role_names:
        return True
    owned = select(Certificate.id).where(Certificate.owner_id == user.id).limit(1)
    return session.scalar(owned) is not None


def recipients(session: Session, message: RequestMessage) -> list[tuple[User, bool]]:
    """Whom to tell of a new message, and whether each is the request's author.

    The author of the message is not told. Officers are told of the
    author's messages; the author of the request of everyone else's.
    Administrators read when they choose: they are not told.

    Args:
        session: The database session.
        message: The message.

    Returns:
        The active accounts, each with True for the request's author.
    """
    request = session.get(CertificateRequest, message.request_id)
    if request is None:
        return []
    found: list[tuple[User, bool]] = []
    if message.author_id != request.requester_id:
        if may_read(session, request.requester, request) and _opens_own_pages(
            session, request.requester
        ):
            found.append((request.requester, True))
        return found
    query = (
        select(User)
        .join(UserRole)
        .where(UserRole.role == RA, User.active.is_(True), User.id != message.author_id)
        .order_by(User.id)
    )
    found.extend(
        (officer, False)
        for officer in session.scalars(query)
        if is_officer(session, officer, request)
    )
    return found


def notify(session: Session, message: RequestMessage, *, language: str) -> None:
    """Ask the job worker to tell the readers of a request, once the message is committed.

    Nothing is sent when AINECA sends no e-mail; the message stands either way.

    Args:
        session: The database session.
        message: The message.
        language: The language of the notice.
    """
    if not mail.ready(session):
        return
    try:
        signup.queue_job(NOTICE_JOB, message.id, language)
    except signup.SignupError:
        return  # the queue logged why nobody was told


# Keeping -------------------------------------------------------------------------------


def purge(session: Session) -> int:
    """Delete the messages of requests closed for longer than :data:`KEPT_DAYS`.

    Args:
        session: The database session; the caller commits.

    Returns:
        How many were deleted.
    """
    closed = select(CertificateRequest.id).where(_expired())
    result = session.execute(
        delete(RequestMessage)
        .where(RequestMessage.request_id.in_(closed))
        .execution_options(synchronize_session=False)
    )
    return int(getattr(result, "rowcount", 0) or 0)
