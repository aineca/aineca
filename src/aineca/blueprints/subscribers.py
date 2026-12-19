# SPDX-License-Identifier: GPL-3.0-or-later
"""Subscribers' accounts, for registration officers."""

from __future__ import annotations

from flask import Blueprint, abort, render_template, request
from flask_babel import get_locale
from flask_babel import gettext as _
from werkzeug.wrappers import Response

from aineca import mail, officers, settings, signup, subscribers
from aineca.auth import accounts, current_actor, current_user, flows
from aineca.blueprints import _inputs as inputs
from aineca.blueprints._accounts import account_error, setup_mail_error
from aineca.blueprints._certificates import PAGE
from aineca.blueprints._done import redirect_done
from aineca.db import get_session
from aineca.inputs import NAME
from aineca.models.auth import User
from aineca.models.pki import Profile
from aineca.profiles import store

bp = Blueprint("subscribers", __name__, url_prefix="/ra/subscribers")


def _account_refusal(error: accounts.AccountError) -> str:
    return account_error(error, self=_("You cannot disable your own account."))


def _load(username: str) -> User:
    user = subscribers.find(get_session(), username, _officer())
    if user is None:
        abort(404)
    return user


def _officer() -> User:
    user = current_user()
    if user is None:  # enforce() refused anonymous requests already
        abort(401)
    return user


def _choices() -> list[tuple[Profile, str]]:
    found = officers.profiles_of(get_session(), _officer())
    return [(p, store.spec_of(p.current).title) for p in found]


@bp.get("/")
def index() -> str:
    """List the subscribers.

    Returns:
        The page.
    """
    return _index()


def _index(error: str = "") -> str:
    session = get_session()
    after = inputs.query("after", NAME)
    found = subscribers.list_all(session, _officer(), after=after, limit=PAGE + 1)
    choices = _choices()
    return render_template(
        "subscribers/index.html",
        users=found[:PAGE],
        more=found[PAGE - 1].username if len(found) > PAGE else None,
        after=after,
        choices=choices,
        own=[(profile, title) for profile, title in choices if profile.self_approval],
        allowed=mail.ready(session) and settings.get(session, settings.SELF_REGISTRATION),
        self_approval=settings.self_approval(session),
        error=error,
    )


# No user name starts with a dash, so this path is nobody's.
@bp.post("/-/open-profiles")
def self_registration() -> Response | tuple[str, int]:
    """Choose the profiles open to people who register by themselves.

    Returns:
        A redirect to the subscribers, or the page with an error.
    """
    session = get_session()
    try:
        signup.set_profiles(
            session, _officer(), actor=current_actor(), names=inputs.several("profiles")
        )
    except signup.SignupError:
        session.rollback()
        return _index(_("This profile does not exist, or you are not attached to it.")), 400
    session.commit()
    return redirect_done("self-registration", "subscribers.index")


def _new_form(form: dict[str, str], chosen: list[str], send: bool, error: str = "") -> str:
    return render_template(
        "subscribers/new.html",
        form=form,
        chosen=chosen,
        choices=_choices(),
        by_mail=signup.setup_by_mail(get_session()),
        send=send,
        hours=signup.SETUP_LINK_HOURS,
        error=error,
    )


@bp.route("/new", methods=["GET", "POST"])
def create() -> str | tuple[str, int]:
    """Create a subscriber's account, and show its setup link or send it.

    Returns:
        The form, or the page with the setup link.
    """
    form = {k: inputs.line(k) for k in ("username", "display_name", "email")}
    chosen = inputs.several("profiles")
    send = inputs.ticked("send_link")
    if request.method != "POST":
        return _new_form(form, chosen, send)
    session = get_session()
    try:
        user, secret = subscribers.create(
            session, actor=current_actor(), officer=_officer(), profiles=chosen, **form
        )
        given = signup.give_setup_link(
            session,
            user,
            secret,
            send=send,
            actor=current_actor(),
            language=str(get_locale()),
        )
    except accounts.AccountError as exc:
        session.rollback()
        return _new_form(form, chosen, send, _account_refusal(exc)), 400
    except signup.SignupError as exc:
        session.rollback()
        sentence, status = setup_mail_error(exc)
        return _new_form(form, chosen, send, sentence), status
    return render_template(
        "subscribers/setup_link.html",
        user=user,
        link=flows.setup_link(given.secret) if given.secret else None,
        given=given,
        hours=signup.SETUP_LINK_HOURS,
        created=True,
    )


def _refusal(user: User) -> str:
    """Why the officer may not change or reset this subscriber."""
    if not subscribers.manageable(user):
        return str(_("This account has other roles: only an administrator can change or reset it."))
    return str(
        _(
            "This account has profiles that are not yours: an administrator, or an officer of "
            "all its profiles, changes or resets it."
        )
    )


def _page(username: str, error: str = "") -> str:
    user = _load(username)
    in_charge = subscribers.in_charge(get_session(), _officer(), user)
    return render_template(
        "subscribers/show.html",
        user=user,
        error=error,
        manageable=in_charge,
        refusal="" if in_charge else _refusal(user),
        chosen=[p.name for p in subscribers.profiles_of(get_session(), user)],
        choices=_choices(),
    )


@bp.get("/<username>")
def show(username: str) -> str:
    """Show a subscriber.

    Args:
        username: The user name.

    Returns:
        The page.
    """
    return _page(username)


@bp.post("/<username>")
def update(username: str) -> Response | tuple[str, int]:
    """Change a subscriber's name, e-mail address or state.

    Args:
        username: The user name.

    Returns:
        A redirect to the subscriber, or the page with an error.
    """
    session = get_session()
    try:
        subscribers.update(
            session,
            _load(username),
            actor=current_actor(),
            acting_user=_officer(),
            display_name=inputs.line("display_name"),
            email=inputs.line("email"),
            active=inputs.ticked("active"),
        )
    except accounts.AccountError as exc:
        session.rollback()
        return _page(username, _account_refusal(exc)), 400
    except subscribers.NotManageableError:
        session.rollback()
        abort(403)
    session.commit()
    return redirect_done("saved", "subscribers.show", username=username)


@bp.post("/<username>/profiles")
def set_profiles(username: str) -> Response | tuple[str, int]:
    """Choose the profiles a subscriber may use.

    Args:
        username: The user name.

    Returns:
        A redirect to the subscriber, or the page with an error.
    """
    session = get_session()
    names = inputs.several("profiles")
    try:
        subscribers.set_profiles(
            session, _load(username), actor=current_actor(), officer=_officer(), names=names
        )
    except accounts.AccountError as exc:
        session.rollback()
        return _page(username, _account_refusal(exc)), 400
    except subscribers.NotManageableError:
        session.rollback()
        abort(403)
    session.commit()
    return redirect_done("saved", "subscribers.show", username=username)


@bp.post("/<username>/reset")
def reset(username: str) -> str | tuple[str, int]:
    """Remove a subscriber's credentials, and show a new setup link.

    Args:
        username: The user name.

    Returns:
        The page with the setup link, or the subscriber's page with an error.
    """
    session = get_session()
    user = _load(username)
    # Who may not reset learns no more than before; the others confirm.
    if not subscribers.in_charge(session, _officer(), user):
        abort(403)
    if not inputs.ticked("confirm"):
        return _page(username, _("Tick the box to confirm: the reset cannot be undone.")), 400
    try:
        secret = subscribers.reset(session, user, actor=current_actor(), officer=_officer())
    except subscribers.NotManageableError:
        session.rollback()
        abort(403)
    session.commit()
    signup.tell_reset(session, user, language=str(get_locale()))
    return render_template(
        "subscribers/setup_link.html", user=user, link=flows.setup_link(secret), created=False
    )
