# SPDX-License-Identifier: GPL-3.0-or-later
"""Subscribers' accounts, for registration officers."""

from __future__ import annotations

from flask import Blueprint, abort, redirect, render_template, request, url_for
from flask_babel import get_locale
from flask_babel import gettext as _
from werkzeug.wrappers import Response

from aineca import mail, officers, settings, signup, subscribers
from aineca.auth import accounts, current_actor, current_user, flows
from aineca.blueprints import _inputs as inputs
from aineca.db import get_session
from aineca.models.auth import User
from aineca.models.pki import Profile
from aineca.profiles import store

bp = Blueprint("subscribers", __name__, url_prefix="/ra/subscribers")


def _message(error: accounts.AccountError) -> str:
    messages = {
        "username": _(
            "A user name has 1 to 64 lower-case letters, digits, dots, dashes or "
            "underscores, and starts with a letter or a digit."
        ),
        "exists": _("This user name is taken."),
        "display-name": _("This name is too long, or holds control or invisible characters."),
        "email": _("This is not an e-mail address AINECA can write to."),
        "profile": _("This profile does not exist, or you are not attached to it."),
        "self": _("You cannot disable your own account."),
    }
    return str(messages[error.code])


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
    return render_template(
        "subscribers/index.html",
        users=subscribers.list_all(session, _officer()),
        choices=_choices(),
        allowed=mail.ready(session) and settings.get(session, settings.SELF_REGISTRATION),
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
    return redirect(url_for("subscribers.index", done="self-registration"), code=303)


@bp.route("/new", methods=["GET", "POST"])
def create() -> str | tuple[str, int]:
    """Create a subscriber's account and show its setup link.

    Returns:
        The form, or the page with the setup link.
    """
    form = {k: inputs.line(k) for k in ("username", "display_name", "email")}
    chosen = inputs.several("profiles")
    if request.method == "GET":
        return render_template("subscribers/new.html", form=form, chosen=chosen, choices=_choices())
    session = get_session()
    try:
        user, secret = subscribers.create(
            session, actor=current_actor(), officer=_officer(), profiles=chosen, **form
        )
    except accounts.AccountError as exc:
        session.rollback()
        page = render_template(
            "subscribers/new.html",
            form=form,
            chosen=chosen,
            choices=_choices(),
            error=_message(exc),
        )
        return page, 400
    session.commit()
    return render_template(
        "subscribers/setup_link.html", user=user, link=flows.setup_link(secret), created=True
    )


def _refusal(user: User) -> str:
    """Why the officer may not change or reset this subscriber."""
    if not subscribers.manageable(user):
        return str(_("This account has other roles: only an administrator can change or reset it."))
    if not subscribers.profiles_of(get_session(), user):
        return str(
            _(
                "This account has no profile yet: only an administrator can change or reset it, "
                "or give it its first profile once it is in use."
            )
        )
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
        return _page(username, _message(exc)), 400
    except subscribers.NotManageableError:
        session.rollback()
        abort(403)
    session.commit()
    return redirect(url_for("subscribers.show", username=username, done="saved"), code=303)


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
        return _page(username, _message(exc)), 400
    except subscribers.NotManageableError:
        session.rollback()
        abort(403)
    session.commit()
    return redirect(url_for("subscribers.show", username=username, done="saved"), code=303)


@bp.post("/<username>/reset")
def reset(username: str) -> str:
    """Remove a subscriber's credentials, and show a new setup link.

    Args:
        username: The user name.

    Returns:
        The page with the setup link.
    """
    session = get_session()
    user = _load(username)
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
