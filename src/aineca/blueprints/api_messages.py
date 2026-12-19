# SPDX-License-Identifier: GPL-3.0-or-later
"""Messages on a request in the API: its author, its officers, the administrators (ADR 0045)."""

from __future__ import annotations

from typing import Any, NoReturn

import marshmallow as ma
from flask import abort as http_abort
from flask.views import MethodView
from flask_babel import get_locale
from flask_smorest import Blueprint as ApiBlueprint
from flask_smorest import abort

from aineca import discussion, registration
from aineca.auth import current_actor, current_user
from aineca.blueprints._api_fields import Prose
from aineca.blueprints.api_ra import my, registry
from aineca.db import get_session
from aineca.models.auth import User
from aineca.models.ra import CertificateRequest, RequestMessage

admins = ApiBlueprint(
    "messages-api",
    __name__,
    url_prefix="/api/v1/admin/requests",
    description="Messages on any request (administrators).",
)

# The answer to each refusal of discussion.write.
_STATUS = {"forbidden": 403, "text": 422, "empty": 422, "closed": 409, "often": 429}


class MessageSchema(ma.Schema):
    """A message, as the request's author reads it: who wrote is not named."""

    id = ma.fields.Integer()
    created = ma.fields.DateTime()
    body = ma.fields.String(metadata={"description": "Plain text, as written"})
    by_author = ma.fields.Function(
        lambda m: m.author_id == m.request.requester_id,
        metadata={"description": "Written by the request's author, else by the authority"},
    )


class NamedMessageSchema(MessageSchema):
    """A message, as an officer or an administrator reads it."""

    author = ma.fields.Function(
        lambda m: m.author.username if m.author else None,
        metadata={"description": "The account that wrote it; null once deleted"},
    )


class NewMessageSchema(ma.Schema):
    """A new message."""

    body = Prose(
        discussion.MAX_LENGTH,
        required=True,
        metadata={"description": "Plain text, never interpreted; no attachment"},
    )


def _caller() -> User:
    user = current_user()
    if user is None:  # enforce() refused anonymous requests already
        http_abort(401)
    return user


def _thread(found: CertificateRequest) -> list[RequestMessage]:
    return discussion.thread(get_session(), found)


def _write(found: CertificateRequest, body: str) -> RequestMessage:
    session = get_session()
    try:
        message = discussion.write(session, found, _caller(), actor=current_actor(), body=body)
    except discussion.DiscussionError as exc:
        _refuse(exc)
    session.commit()
    discussion.notify(session, message, language=str(get_locale()))
    return message


def _refuse(error: discussion.DiscussionError) -> NoReturn:
    get_session().rollback()
    abort(_STATUS[error.code], message=str(error))
    raise AssertionError  # abort() raised


def _own(number: int) -> CertificateRequest:
    found = get_session().get(CertificateRequest, number)
    if found is None or found.requester_id != _caller().id:
        abort(404, message="no such request")
    return found  # type: ignore[return-value]


def _officers(number: int) -> CertificateRequest:
    found = registration.find_request(get_session(), number, _caller())
    if found is None:
        abort(404, message="no such request")
    return found  # type: ignore[return-value]


def _any(number: int) -> CertificateRequest:
    found = discussion.find(get_session(), number, _caller())
    if found is None:
        abort(404, message="no such request")
    return found  # type: ignore[return-value]


@my.route("/requests/<int:number>/messages")
class MyMessages(MethodView):
    """The messages on one of the caller's requests."""

    @my.response(200, MessageSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, number: int) -> list[RequestMessage]:
        """List them, the first one first."""
        return _thread(_own(number))

    @my.arguments(NewMessageSchema)  # type: ignore[untyped-decorator]
    @my.response(201, MessageSchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any], number: int) -> RequestMessage:
        """Write to the registration authority, while the request is open."""
        return _write(_own(number), data["body"])


@registry.route("/requests/<int:number>/messages")
class Messages(MethodView):
    """The messages on a request of the calling officer's profiles."""

    @registry.response(200, NamedMessageSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, number: int) -> list[RequestMessage]:
        """List them, the first one first."""
        return _thread(_officers(number))

    @registry.arguments(NewMessageSchema)  # type: ignore[untyped-decorator]
    @registry.response(201, NamedMessageSchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any], number: int) -> RequestMessage:
        """Write to the request's author, while the request is open."""
        return _write(_officers(number), data["body"])


@admins.route("/<int:number>/messages")
class AnyMessages(MethodView):
    """The messages on any request."""

    @admins.response(200, NamedMessageSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, number: int) -> list[RequestMessage]:
        """List them, the first one first."""
        return _thread(_any(number))

    @admins.arguments(NewMessageSchema)  # type: ignore[untyped-decorator]
    @admins.response(201, NamedMessageSchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any], number: int) -> RequestMessage:
        """Write on a request, while it is open."""
        return _write(_any(number), data["body"])
