# SPDX-License-Identifier: GPL-3.0-or-later
"""REST API for accounts, roles and settings, and for the caller's own account."""

from __future__ import annotations

from typing import Any

import marshmallow as ma
from flask import abort as http_abort
from flask import g
from flask.views import MethodView
from flask_babel import get_locale
from flask_smorest import Blueprint as ApiBlueprint
from flask_smorest import abort
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from aineca import audit, dual, inputs, mail, nominations, settings, signup
from aineca.audit import personal
from aineca.auth import accounts, current_actor, current_user, flows, principal, require
from aineca.auth.roles import CA, ROLES
from aineca.blueprints._accounts import SETUP_MAIL_STATUS
from aineca.blueprints._api_fields import (
    SEND_LINK,
    Line,
    NamePageSchema,
    computed,
    link_sent_field,
    setup_link_field,
)
from aineca.config import SMTP_SECURITY
from aineca.db import get_session
from aineca.jobs import worker_state
from aineca.models.auth import ApiToken, User
from aineca.models.ra import Proposal

blp = ApiBlueprint(
    "users-api",
    __name__,
    url_prefix="/api/v1/users",
    description="Accounts and their roles.",
)
me = ApiBlueprint(
    "me-api",
    __name__,
    url_prefix="/api/v1/me",
    description="The account behind the token or certificate.",
)

options = ApiBlueprint(
    "settings-api",
    __name__,
    url_prefix="/api/v1/settings",
    description="Settings of AINECA itself (administrators).",
)

ERRORS = {
    "username": (
        "a user name has 1 to 64 lower-case letters, digits, dots, dashes or underscores, "
        "and starts with a letter or a digit"
    ),
    "exists": "this user name is taken",
    "display-name": "a display name has at most 200 characters, none invisible",
    "email": "this is not an e-mail address AINECA can write to",
    "role": "unknown role",
    "self": "you cannot disable your own account",
    "self-roles": "you cannot change your own roles",
    "ca-agreement": (
        "the CA administrator role is given, and a CA administrator reset, on the server "
        "(aineca-manage) or with a CA administrator's agreement"
    ),
    "last-admin": "AINECA needs at least one active administrator",
    "email-taken": "another account has confirmed this address",
}
# Refusals that depend on other accounts or on who asks, not on the values sent.
CONFLICTS = frozenset({"exists", "self", "self-roles", "ca-agreement", "last-admin", "email-taken"})
_AWAITING = (
    "The CA administrator role (user.ca) and the reset (user.reset) proposed for the "
    "account, which wait for a CA administrator's agreement: id, kind, proposed_by"
)


def _awaiting(user: User) -> list[dict[str, Any]]:
    """The open proposals about an account, read once for a whole list."""
    found: dict[int, list[dict[str, Any]]] | None = g.get("aineca_awaiting")
    if found is None:
        found = {}
        for p in get_session().scalars(
            select(Proposal)
            .where(Proposal.user_id.is_not(None), Proposal.status == "open")
            .options(selectinload(Proposal.proposed_by))
            .order_by(Proposal.id)
        ):
            found.setdefault(p.user_id or 0, []).append(
                {"id": p.id, "kind": p.kind, "proposed_by": p.proposed_by.username}
            )
        g.aineca_awaiting = found
    return found.get(user.id, [])


class UserSchema(ma.Schema):
    """An account."""

    username = ma.fields.String(required=True)
    display_name = ma.fields.String(required=True)
    email = ma.fields.String(required=True)
    email_verified = computed(
        "boolean",
        lambda u: u.email_verified is not None,
        "Whether the owner proved they read this address",
    )
    roles = computed("array", lambda u: sorted(u.role_names), "Roles")
    active = ma.fields.Boolean(required=True)
    set_up = computed(
        "boolean",
        lambda u: u.setup_hash is None and bool(u.password_hash),
        "Whether the owner has set the account up",
    )
    webauthn_credentials = computed("integer", lambda u: len(u.webauthn))
    totp = computed("boolean", lambda u: u.totp is not None)
    created = ma.fields.AwareDateTime(required=True)
    last_login = ma.fields.AwareDateTime(allow_none=True)
    awaiting = computed("array", _awaiting, _AWAITING)


_ROLE_FIELD = ma.fields.List(
    ma.fields.String(validate=ma.validate.OneOf(ROLES)),
    metadata={"description": "admin, ca, ra, auditor or subscriber"},
)


class NewUserSchema(ma.Schema):
    """A new account."""

    username = Line(inputs.NAME, required=True)
    display_name = Line(inputs.TITLE, load_default="")
    email = Line(mail.MAX_ADDRESS, load_default="")
    roles = ma.fields.List(
        ma.fields.String(validate=ma.validate.OneOf(ROLES)),
        load_default=list,
        metadata={
            "description": "admin, ca, ra, auditor or subscriber. ca is proposed, and given "
            "once a CA administrator agrees (proposal)"
        },
    )
    send_link = ma.fields.Boolean(load_default=False, metadata={"description": SEND_LINK})


class UserChangeSchema(ma.Schema):
    """Changes to an account; omitted fields stay as they are."""

    display_name = Line(
        inputs.TITLE,
    )
    email = Line(
        mail.MAX_ADDRESS,
    )
    roles = ma.fields.List(
        ma.fields.String(validate=ma.validate.OneOf(ROLES)),
        metadata={
            "description": "admin, ca, ra, auditor or subscriber; never one's own. ca added "
            "is proposed, and given once a CA administrator agrees (202, awaiting)"
        },
    )
    active = ma.fields.Boolean()


class SetupSchema(ma.Schema):
    """An account and its one-time setup link."""

    user = ma.fields.Nested(UserSchema, required=True)
    setup_link = setup_link_field(accounts.SETUP_HOURS)
    link_sent = link_sent_field()
    proposal = ma.fields.Integer(
        allow_none=True,
        metadata={
            "description": "The proposal that waits for a CA administrator's agreement: the "
            "CA administrator role of a new account, or the reset of a CA administrator, "
            "whose link opens nothing until then"
        },
    )


class MeSchema(ma.Schema):
    """The caller."""

    user = ma.fields.Nested(UserSchema, required=True)
    via = ma.fields.String(required=True, metadata={"description": "token or certificate"})
    permissions = ma.fields.List(ma.fields.String(), required=True)


class TokenSchema(ma.Schema):
    """An API token (never its secret)."""

    id = ma.fields.Integer(required=True)
    name = ma.fields.String(required=True)
    created = ma.fields.AwareDateTime(required=True)
    expires = ma.fields.AwareDateTime(required=True)
    last_used = ma.fields.AwareDateTime(allow_none=True)
    roles = ma.fields.List(
        ma.fields.String(),
        required=True,
        metadata={
            "description": "The roles chosen when the token was made; it acts only with"
            " those its owner still holds."
        },
    )


class MailServerSchema(ma.Schema):
    """The server that outgoing e-mail goes through."""

    host = Line(mail.MAX_HOST, required=True, metadata={"description": "Host name or IP address"})
    port = ma.fields.Integer(load_default=587, validate=ma.validate.Range(1, 65535))
    security = ma.fields.String(
        load_default="starttls",
        validate=ma.validate.OneOf(SMTP_SECURITY),
        metadata={"description": "none is for a relay on AINECA's own machine only"},
    )
    username = Line(
        mail.MAX_USERNAME,
        load_default="",
        metadata={
            "description": "Login, if the server asks for one. Its password is in the "
            "configuration file, for the server named by smtp_password_host"
        },
    )
    sender = Line(
        mail.MAX_SENDER, required=True, metadata={"description": "Such as AINECA <pki@example.org>"}
    )


_SETUP_BY_MAIL = (
    "Whether a subscriber's setup link may go by e-mail: when their account is created "
    "with send_link, or when they ask for a new one before setting it up"
)


class SettingsSchema(ma.Schema):
    """Changes to the settings kept in the database; omitted ones stay as they are."""

    self_registration = ma.fields.Boolean(
        metadata={"description": "Whether people may create their own account"}
    )
    setup_by_mail = ma.fields.Boolean(metadata={"description": _SETUP_BY_MAIL})
    self_approval = ma.fields.Boolean(
        metadata={
            "description": "Whether the profiles that say so let officers approve their "
            "own requests"
        }
    )
    mail = ma.fields.Nested(
        MailServerSchema,
        allow_none=True,
        metadata={
            "description": "The mail server, or null to stop sending. Refused if the "
            "configuration file sets it"
        },
    )


class SettingsStateSchema(ma.Schema):
    """The settings, and what they depend on."""

    self_registration = ma.fields.Boolean(
        required=True, metadata={"description": "Whether people may create their own account"}
    )
    setup_by_mail = ma.fields.Boolean(required=True, metadata={"description": _SETUP_BY_MAIL})
    self_approval = ma.fields.Boolean(
        required=True,
        metadata={
            "description": "Whether the profiles that say so let officers approve their "
            "own requests"
        },
    )
    mail = ma.fields.Nested(
        MailServerSchema,
        required=True,
        allow_none=True,
        metadata={"description": "The mail server in use, or null"},
    )
    mail_from_file = ma.fields.Boolean(
        required=True,
        metadata={"description": "Whether the configuration file sets the mail server"},
    )

    mail_ready = ma.fields.Boolean(
        required=True, metadata={"description": "Whether AINECA can send e-mail"}
    )
    worker_running = ma.fields.Boolean(
        required=True,
        metadata={"description": "Whether the job worker, which sends the messages, runs"},
    )
    self_registration_open = ma.fields.Boolean(
        required=True,
        metadata={"description": "Whether someone can register now: needs an open profile too"},
    )


def _load(username: str) -> User:
    user = accounts.find(get_session(), username)
    if user is None:
        abort(404, message="no such account")
    return user  # type: ignore[return-value]


def _me() -> User:
    user = current_user()
    if user is None:  # users.manage needs an account
        http_abort(401)
    return user


@blp.route("")
class Users(MethodView):
    """Accounts."""

    @blp.arguments(NamePageSchema, location="query")  # type: ignore[untyped-decorator]
    @blp.response(200, UserSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, page: dict[str, Any]) -> list[User]:
        """List the accounts by user name, a page at a time."""
        query = select(User).options(selectinload(User.webauthn), selectinload(User.totp))
        return list(get_session().scalars(accounts.by_name(query, **page)))

    @require("users.manage")
    @blp.arguments(NewUserSchema)  # type: ignore[untyped-decorator]
    @blp.response(201, SetupSchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any]) -> dict[str, Any]:
        """Create an account; its owner sets it up from the link returned or sent."""
        session = get_session()
        send, roles = data.pop("send_link"), data.pop("roles")
        proposal = None
        try:
            # The CA administrator role waits for a CA administrator's agreement (A2-H3).
            user, secret = accounts.create(
                session,
                actor=current_actor(),
                opened_by=current_user(),
                roles=[role for role in roles if role != CA],
                **data,
            )
            if CA in roles:
                if send:
                    raise signup.SignupError(
                        "roles", "only a subscriber's setup link goes by e-mail"
                    )
                proposal = nominations.propose_role(session, user, by=_me(), actor=current_actor())
            given = signup.give_setup_link(
                session, user, secret, send=send, actor=current_actor(), language=str(get_locale())
            )
        except accounts.AccountError as exc:
            session.rollback()
            abort(409 if exc.code in CONFLICTS else 422, message=ERRORS[exc.code])
        except dual.DualError as exc:
            session.rollback()
            abort(409, message=str(exc))
        except signup.SignupError as exc:
            session.rollback()
            abort(SETUP_MAIL_STATUS.get(exc.code, 503), message=str(exc))
        return {
            "user": user,
            "setup_link": flows.setup_link(given.secret) if given.secret else None,
            "link_sent": given.sent_to is not None,
            "proposal": proposal.id if proposal else None,
        }


@blp.route("/<username>")
class UserItem(MethodView):
    """One account."""

    @blp.response(200, UserSchema)  # type: ignore[untyped-decorator]
    def get(self, username: str) -> User:
        """Return one account."""
        return _load(username)

    @require("users.manage")
    @blp.arguments(UserChangeSchema)  # type: ignore[untyped-decorator]
    @blp.response(200, UserSchema)  # type: ignore[untyped-decorator]
    @blp.alt_response(  # type: ignore[untyped-decorator]
        202, schema=UserSchema, description="The CA administrator role is proposed: see awaiting"
    )
    def patch(self, data: dict[str, Any], username: str) -> User | tuple[User, int]:
        """Change an account's roles, state or names."""
        user, session = _load(username), get_session()
        roles = data.pop("roles", None)
        # The CA administrator role waits for a CA administrator's agreement (A2-H3).
        naming = roles is not None and CA in roles and CA not in user.role_names
        try:
            accounts.update(
                session,
                user,
                actor=current_actor(),
                acting_user=current_user(),
                roles=None if roles is None else [r for r in roles if r != CA or not naming],
                **data,
            )
            proposed = naming and not any(
                p.kind == dual.GIVE_CA for p in nominations.open_about(session, user)
            )
            if proposed:
                nominations.propose_role(session, user, by=_me(), actor=current_actor())
        except accounts.AccountError as exc:
            session.rollback()
            abort(409 if exc.code in CONFLICTS else 422, message=ERRORS[exc.code])
        except dual.DualError as exc:
            session.rollback()
            abort(409, message=str(exc))
        session.commit()
        return (user, 202) if naming else user


@blp.route("/<username>/reset")
class UserReset(MethodView):
    """Resetting an account whose owner lost a factor."""

    @require("users.manage")
    @blp.response(200, SetupSchema)  # type: ignore[untyped-decorator]
    @blp.alt_response(  # type: ignore[untyped-decorator]
        202,
        schema=SetupSchema,
        description="A CA administrator's reset is proposed: nothing is removed, and the "
        "link opens nothing, until another CA administrator agrees",
    )
    def post(self, username: str) -> dict[str, Any] | tuple[dict[str, Any], int]:
        """Remove the password and second factors, and return a new setup link."""
        user, session = _load(username), get_session()
        if CA in user.role_names:
            # A CA administrator's reset waits for another one's agreement (A2-H3).
            try:
                proposal, secret = nominations.propose_reset(
                    session, user, by=_me(), actor=current_actor()
                )
            except dual.DualError as exc:
                session.rollback()
                abort(409, message=str(exc))
            session.commit()
            link = flows.setup_link(secret)
            return {
                "user": user,
                "setup_link": link,
                "link_sent": False,
                "proposal": proposal.id,
            }, 202
        secret = accounts.reset(session, user, actor=current_actor(), opened_by=current_user())
        session.commit()
        signup.tell_reset(session, user, language=str(get_locale()))
        return {"user": user, "setup_link": flows.setup_link(secret), "link_sent": False}


@blp.route("/<username>/proposals/<int:number>")
class UserProposal(MethodView):
    """A proposal about an account."""

    @require("users.manage")
    @blp.response(204)  # type: ignore[untyped-decorator]
    def delete(self, username: str, number: int) -> None:
        """Withdraw one's own proposal about the account."""
        user, session = _load(username), get_session()
        proposal = session.get(Proposal, number)
        if proposal is None or proposal.user_id != user.id:
            abort(404, message="no such proposal")
        try:
            dual.withdraw(session, proposal, user=_me(), actor=current_actor())  # type: ignore[arg-type]
        except dual.DualError as exc:
            session.rollback()
            abort(409, message=str(exc))
        session.commit()


@options.route("")
class Settings(MethodView):
    """The settings."""

    @options.response(200, SettingsStateSchema)  # type: ignore[untyped-decorator]
    def get(self) -> dict[str, Any]:
        """Return the settings."""
        session = get_session()
        return {
            "self_registration": settings.get(session, settings.SELF_REGISTRATION),
            "setup_by_mail": settings.get(session, settings.SETUP_BY_MAIL),
            "self_approval": settings.self_approval(session),
            "mail": mail.server(session),
            "mail_from_file": mail.from_file() is not None,
            "mail_ready": mail.ready(session),
            "worker_running": worker_state() == "running",
            "self_registration_open": signup.is_open(session),
        }

    @options.arguments(SettingsSchema)  # type: ignore[untyped-decorator]
    @options.response(200, SettingsStateSchema)  # type: ignore[untyped-decorator]
    def patch(self, data: dict[str, Any]) -> dict[str, Any]:
        """Change the settings: all that are given, or none."""
        session = get_session()
        try:
            if "mail" in data:
                server = mail.check(**data["mail"]) if data["mail"] else None
                mail.configure(session, actor=current_actor(), value=server)
            if "self_registration" in data:
                signup.allow(session, actor=current_actor(), value=data["self_registration"])
            if "setup_by_mail" in data:
                signup.allow_setup_by_mail(
                    session, actor=current_actor(), value=data["setup_by_mail"]
                )
            if "self_approval" in data:
                settings.change(
                    session,
                    actor=current_actor(),
                    key=settings.SELF_APPROVAL,
                    value=data["self_approval"],
                )
        except mail.MailSettingError as exc:
            session.rollback()
            abort(409 if exc.code == "file" else 422, message=str(exc))
        except signup.SignupError as exc:
            session.rollback()
            abort(409, message=str(exc))
        session.commit()
        return self.get()  # type: ignore[no-any-return]


@me.route("")
class Me(MethodView):
    """The caller."""

    @me.response(200, MeSchema)  # type: ignore[untyped-decorator]
    def get(self) -> dict[str, Any]:
        """Return the caller's account and what it may do."""
        found = principal()
        if found is None:  # enforce() refused anonymous requests already
            http_abort(401)
        return {
            "user": found.user,
            "via": found.via,
            # A token may do less than its owner.
            "permissions": sorted(found.permissions),
        }


@me.route("/tokens")
class MyTokens(MethodView):
    """The caller's API tokens (created on the account page only)."""

    @me.response(200, TokenSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self) -> list[ApiToken]:
        """List the caller's tokens."""
        user = current_user()
        if user is None:
            http_abort(401)
        return list(user.tokens)


@me.route("/tokens/<int:token_id>")
class MyToken(MethodView):
    """One of the caller's API tokens."""

    @me.response(204)  # type: ignore[untyped-decorator]
    def delete(self, token_id: int) -> None:
        """Revoke a token, such as the one making this call."""
        user = current_user()
        if user is None:
            http_abort(401)
        token = get_session().get(ApiToken, token_id)
        if token is None or token.user_id != user.id:
            abort(404, message="no such token")
        get_session().delete(token)
        audit.record(
            get_session(),
            actor=current_actor(),
            action="auth.token.revoke",
            target=accounts.target(user),
            details=personal.apart(
                get_session(),
                "auth.token.revoke",
                {"name": token.name},  # type: ignore[union-attr]
                user_id=user.id,
            ),
        )
        get_session().commit()
