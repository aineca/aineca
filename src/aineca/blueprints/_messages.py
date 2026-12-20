# SPDX-License-Identifier: GPL-3.0-or-later
"""Messages on a request, in the pages of its author, its officers and the administrators."""

from __future__ import annotations

from typing import Any

from flask import g, url_for
from flask_babel import get_locale
from flask_babel import gettext as _
from werkzeug.wrappers import Response

from aineca import discussion
from aineca.auth import current_actor
from aineca.blueprints import _inputs as inputs
from aineca.blueprints._done import redirect_done
from aineca.db import get_session
from aineca.models.auth import User
from aineca.models.ra import CertificateRequest

# Where a refused message waits for the page that shows it again.
_REFUSED = "refused_message"


def context(
    request: CertificateRequest, viewer: User, *, as_author: bool, endpoint: str
) -> dict[str, Any]:
    """What ``registration/_messages.html`` needs.

    Args:
        request: The request.
        viewer: Who reads.
        as_author: Whether the page is its author's: other people's names are
            then not shown.
        endpoint: Where the form posts, given the request's number.

    Returns:
        The template's values.
    """
    session = get_session()
    draft, problem = g.get(_REFUSED, ("", ""))
    return {
        "draft": draft,
        "problem": problem,
        "thread": discussion.thread(session, request),
        "as_author": as_author,
        "writable": request.status in discussion.OPEN
        and discussion.may_write(session, viewer, request),
        "message_action": url_for(endpoint, number=request.id),
        "max_length": discussion.MAX_LENGTH,
        "open_statuses": discussion.OPEN,
    }


def refused(error: discussion.DiscussionError) -> tuple[str, int]:
    """Keep the refused message and why, for the page that shows it again.

    The text passed the checks of every form already: only its length, the
    request or the limits refused it.

    Args:
        error: The refusal.

    Returns:
        The sentence, for the top of the page too, and the HTTP status.
    """
    sentence, status = refusal(error)
    g.setdefault(_REFUSED, (inputs.prose("message"), sentence))
    return sentence, status


def refusal(error: discussion.DiscussionError) -> tuple[str, int]:
    """The sentence and status for a refused message.

    Args:
        error: The refusal.

    Returns:
        The sentence, in the reader's language, and the HTTP status.
    """
    known = {
        "forbidden": (_("You may not write on this request."), 403),
        "text": (
            _(
                "The message is too long, or holds control characters. Plain text only, at "
                "most %(num)d characters.",
                num=discussion.MAX_LENGTH,
            ),
            400,
        ),
        "empty": (_("Write something first."), 400),
        "closed": (_("The request is closed: no new message can be written."), 409),
        "often": (
            _(
                "You wrote too many messages: at most %(request)d on one request, and %(day)d "
                "a day.",
                request=discussion.PER_REQUEST,
                day=discussion.PER_DAY,
            ),
            429,
        ),
    }
    sentence, status = known[error.code]
    return str(sentence), status


def post(request: CertificateRequest, author: User, *, endpoint: str) -> Response:
    """Write the message of the form, and go back to the request.

    Args:
        request: The request.
        author: Who writes.
        endpoint: The request's page, given its number.

    Returns:
        A redirect to the request.

    Raises:
        DiscussionError: If the message is refused; nothing is committed.
    """
    session = get_session()
    try:
        message = discussion.write(
            session,
            request,
            author,
            actor=current_actor(),
            # Checked for its length below, to say so on the request's page.
            body=inputs.prose("message"),
        )
    except discussion.DiscussionError:
        session.rollback()
        raise
    session.commit()
    discussion.notify(session, message, language=str(get_locale()))
    return redirect_done("message", endpoint, number=request.id, _anchor="messages")
