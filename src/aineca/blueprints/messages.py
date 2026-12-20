# SPDX-License-Identifier: GPL-3.0-or-later
"""Administrators' pages for the messages on any request (ADR 0045)."""

from __future__ import annotations

from flask import Blueprint, abort, redirect, render_template, url_for
from werkzeug.wrappers import Response

from aineca import discussion
from aineca.auth import current_user
from aineca.blueprints import _inputs as inputs
from aineca.blueprints import _messages as messages
from aineca.blueprints import _numbers as numbers
from aineca.blueprints._pki_labels import STATUS_LABELS
from aineca.db import get_session
from aineca.models.auth import User
from aineca.models.ra import CertificateRequest

bp = Blueprint("messages", __name__, url_prefix="/admin/requests")


def _admin() -> User:
    user = current_user()
    if user is None:  # enforce() refused anonymous requests already
        abort(401)
    return user


def _request(number: int) -> CertificateRequest:
    found = discussion.find(get_session(), number, _admin())
    if found is None:
        abort(404)
    return found


@bp.get("/")
def index() -> str | tuple[str, int] | Response:
    """Ask for a request's number, and go to its messages.

    Returns:
        The page, or a redirect to the request's messages.
    """
    text = inputs.query("number", limit=10)
    if not text:
        return render_template("messages/index.html", wrong=False)
    if not (text.isascii() and text.isdigit()) or not 0 < int(text) <= numbers.INTEGER:
        return render_template("messages/index.html", wrong=True), 400
    return redirect(url_for("messages.show", number=int(text)), code=303)


def _page(found: CertificateRequest, error: str = "") -> str:
    return render_template(
        "messages/show.html",
        req=found,
        error=error,
        status_labels=STATUS_LABELS,
        **messages.context(found, _admin(), as_author=False, endpoint="messages.write"),
    )


@bp.get("/<int:number>")
def show(number: int) -> str:
    """Show the messages on a request.

    Args:
        number: The request's number.

    Returns:
        The page.
    """
    return _page(_request(number))


@bp.post("/<int:number>/messages")
def write(number: int) -> Response | tuple[str, int]:
    """Write a message on a request.

    Args:
        number: The request's number.

    Returns:
        A redirect to the messages, or the page with an error.
    """
    found = _request(number)
    try:
        return messages.post(found, _admin(), endpoint="messages.show")
    except discussion.DiscussionError as exc:
        sentence, status = messages.refused(exc)
        return _page(_request(number), sentence), status
