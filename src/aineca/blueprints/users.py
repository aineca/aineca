# SPDX-License-Identifier: GPL-3.0-or-later
"""Accounts and roles, for administrators (auditors may read)."""

from __future__ import annotations

from flask import Blueprint, abort, render_template, request
from flask_babel import get_locale
from sqlalchemy import select
from sqlalchemy.orm import selectinload
from werkzeug.wrappers import Response

from aineca import audit, dual, nominations, signup
from aineca.audit import personal
from aineca.auth import accounts, current_actor, current_user, flows, require
from aineca.auth.roles import CA, ROLE_LABELS, ROLE_SUMMARIES, ROLES
from aineca.blueprints import _dual
from aineca.blueprints import _inputs as inputs
from aineca.blueprints._accounts import account_error, setup_mail_error
from aineca.blueprints._certificates import PAGE
from aineca.blueprints._done import redirect_done
from aineca.db import get_session
from aineca.inputs import NAME
from aineca.models.auth import ApiToken, User
from aineca.models.ra import Proposal

bp = Blueprint("users", __name__, url_prefix="/admin/users")


def _roles_context() -> dict[str, object]:
    return {
        "roles": [(r, ROLE_LABELS[r], ROLE_SUMMARIES[r]) for r in ROLES],
        "by_mail": signup.setup_by_mail(get_session()),
        "hours": signup.SETUP_LINK_HOURS,
    }


def _load(username: str) -> User:
    user = accounts.find(get_session(), username)
    if user is None:
        abort(404)
    return user


def _me() -> User:
    user = current_user()
    if user is None:  # users.manage needs an account
        abort(401)
    return user


def _show(user: User, status: int = 200, **more: object) -> tuple[str, int]:
    return render_template(
        "users/show.html",
        user=user,
        role_labels=ROLE_LABELS,
        proposals=nominations.open_about(get_session(), user),
        **more,
        **_roles_context(),
    ), status


@bp.get("/")
def index() -> str:
    """List the accounts.

    Returns:
        The page.
    """
    after = inputs.query("after", NAME)
    query = select(User).options(selectinload(User.webauthn), selectinload(User.totp))
    found = list(get_session().scalars(accounts.by_name(query, after=after, limit=PAGE + 1)))
    return render_template(
        "users/index.html",
        users=found[:PAGE],
        more=found[PAGE - 1].username if len(found) > PAGE else None,
        after=after,
        role_labels=ROLE_LABELS,
    )


@bp.route("/new", methods=["GET", "POST"])
@require("users.manage")
def create() -> str | tuple[str, int]:
    """Create an account, and show its setup link or send it.

    Returns:
        The form, or the page with the setup link.
    """
    send = inputs.ticked("send_link")
    if request.method != "POST":
        return render_template("users/new.html", form={}, send=send, **_roles_context())
    username = inputs.line("username")
    display_name = inputs.line("display_name")
    email = inputs.line("email")
    roles = inputs.several("roles")
    form = {"username": username, "display_name": display_name, "email": email, "roles": roles}
    session = get_session()
    proposal = None
    try:
        # The CA administrator role waits for a CA administrator's agreement (A2-H3).
        user, secret = accounts.create(
            session,
            actor=current_actor(),
            username=username,
            roles=[role for role in roles if role != CA],
            display_name=display_name,
            email=email,
            opened_by=current_user(),
        )
        if CA in roles:
            if send:
                raise signup.SignupError("roles", "only a subscriber's setup link goes by e-mail")
            proposal = nominations.propose_role(session, user, by=_me(), actor=current_actor())
        given = signup.give_setup_link(
            session, user, secret, send=send, actor=current_actor(), language=str(get_locale())
        )
    except accounts.AccountError as exc:
        session.rollback()
        return render_template(
            "users/new.html", form=form, send=send, error=account_error(exc), **_roles_context()
        ), 400
    except dual.DualError as exc:
        session.rollback()
        return render_template(
            "users/new.html", form=form, send=send, error=_dual.refusal(exc), **_roles_context()
        ), 409
    except signup.SignupError as exc:
        session.rollback()
        sentence, status = setup_mail_error(exc)
        return render_template(
            "users/new.html", form=form, send=send, error=sentence, **_roles_context()
        ), status
    return render_template(
        "users/setup_link.html",
        user=user,
        link=flows.setup_link(given.secret) if given.secret else None,
        given=given,
        hours=signup.SETUP_LINK_HOURS,
        created=True,
        proposal=proposal,
    )


@bp.get("/<username>")
def show(username: str) -> str:
    """Show one account.

    Args:
        username: The user name.

    Returns:
        The page.
    """
    return _show(_load(username))[0]


@bp.post("/<username>")
@require("users.manage")
def update(username: str) -> Response | str | tuple[str, int]:
    """Change an account's roles, state and names.

    Args:
        username: The user name.

    Returns:
        A redirect to the account's page, the page with the requests sent
        back for approval, or the page with an error.
    """
    user, session = _load(username), get_session()
    roles = inputs.several("roles")
    # The CA administrator role waits for a CA administrator's agreement (A2-H3).
    naming = CA in roles and CA not in user.role_names
    try:
        changes = accounts.update(
            session,
            user,
            actor=current_actor(),
            acting_user=current_user(),
            roles=[role for role in roles if role != CA or not naming],
            active=inputs.ticked("active"),
            display_name=inputs.line("display_name"),
            email=inputs.line("email"),
        )
        proposed = naming and not any(
            p.kind == dual.GIVE_CA for p in nominations.open_about(session, user)
        )
        if proposed:
            nominations.propose_role(session, user, by=_me(), actor=current_actor())
    except accounts.AccountError as exc:
        session.rollback()
        return _show(_load(username), 400, error=account_error(exc))
    except dual.DualError as exc:
        session.rollback()
        return _show(_load(username), 409, error=_dual.refusal(exc))
    session.commit()
    sent_back = changes.get("requests_sent_back")
    detached = changes.get("officer_of")
    if sent_back or detached or proposed:
        # Shown once, to whoever made the change; the audit log keeps them.
        return _show(user, sent_back=sent_back, detached=detached, proposed=proposed)[0]
    return redirect_done("saved", "users.show", username=user.username)


@bp.post("/<username>/reset")
@require("users.manage")
def reset(username: str) -> str | tuple[str, int]:
    """Remove the account's password and factors, and show a new setup link.

    Args:
        username: The user name.

    Returns:
        The page with the setup link, or the account's page with an error.
    """
    user, session = _load(username), get_session()
    proposal = None
    try:
        if not inputs.ticked("confirm"):
            raise accounts.AccountError("confirm", "the reset was not confirmed")
        if CA in user.role_names:
            # A CA administrator's reset waits for another one's agreement (A2-H3).
            proposal, secret = nominations.propose_reset(
                session, user, by=_me(), actor=current_actor()
            )
        else:
            secret = accounts.reset(session, user, actor=current_actor(), opened_by=current_user())
    except accounts.AccountError as exc:
        session.rollback()
        return _show(_load(username), 400, error=account_error(exc))
    except dual.DualError as exc:
        session.rollback()
        return _show(_load(username), 409, error=_dual.refusal(exc))
    session.commit()
    if proposal is None:
        signup.tell_reset(session, user, language=str(get_locale()))
    return render_template(
        "users/setup_link.html",
        user=user,
        link=flows.setup_link(secret),
        created=False,
        proposal=proposal,
    )


@bp.post("/<username>/proposals/<int:number>/withdraw")
@require("users.manage")
def withdraw(username: str, number: int) -> Response | tuple[str, int]:
    """Withdraw one's own proposal about the account.

    Args:
        username: The user name.
        number: The proposal's number.

    Returns:
        A redirect to the account's page, or the page with the refusal.
    """
    user, session = _load(username), get_session()
    proposal = session.get(Proposal, number)
    if proposal is None or proposal.user_id != user.id:
        abort(404)
    try:
        dual.withdraw(session, proposal, user=_me(), actor=current_actor())
    except dual.DualError as exc:
        session.rollback()
        return _show(_load(username), 409, error=_dual.refusal(exc))
    session.commit()
    return redirect_done("withdrawn", "users.show", username=user.username)


@bp.post("/<username>/tokens/<int:token_id>/revoke")
@require("users.manage")
def revoke_token(username: str, token_id: int) -> Response:
    """Revoke one of the account's API tokens.

    Args:
        username: The user name.
        token_id: The token's row.

    Returns:
        A redirect to the account's page.
    """
    user = _load(username)
    token = get_session().get(ApiToken, token_id)
    if token is None or token.user_id != user.id:
        abort(404)
    get_session().delete(token)
    audit.record(
        get_session(),
        actor=current_actor(),
        action="auth.token.revoke",
        target=accounts.target(user),
        details=personal.apart(
            get_session(), "auth.token.revoke", {"name": token.name}, user_id=user.id
        ),
    )
    get_session().commit()
    return redirect_done("revoked", "users.show", username=user.username)
