# SPDX-License-Identifier: GPL-3.0-or-later
"""Creating one's own account, when the administrators allow it (ADR 0031)."""

from __future__ import annotations

from typing import Final

from flask import (
    Blueprint,
    abort,
    current_app,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_babel import get_locale
from flask_babel import gettext as _
from redis.exceptions import RedisError
from werkzeug.wrappers import Response

from aineca import signup
from aineca.auth import accounts, current_actor, current_user
from aineca.blueprints import _inputs as inputs
from aineca.db import get_session
from aineca.inputs import NAME
from aineca.jobs import get_redis
from aineca.models.auth import EmailConfirmation
from aineca.profiles import store
from aineca.proxies import limit_key

bp = Blueprint("signup", __name__, url_prefix="/register")

# Links asked for from one network address, per hour.
ADDRESS_LIMIT: Final = 10
_WINDOW: Final = 3600


@bp.before_request
def _only_when_open() -> Response | None:
    """Hide the pages while registration is closed, and from signed-in people."""
    if current_user() is not None:
        return redirect(url_for("public.index"))
    if not signup.is_open(get_session()):
        abort(404)
    return None


def _too_many() -> bool:
    """Count this request, and say whether its sender made too many."""
    key = f"aineca:signup:{limit_key(request.remote_addr)}"
    try:
        client = get_redis()
        count = int(client.incr(key))
        client.expire(key, _WINDOW, nx=True)
    except RedisError:
        # Nothing can be sent either: the queue is in the same place.
        current_app.logger.warning("cannot count registrations in Valkey")
        return False
    return count > ADDRESS_LIMIT


def _choices() -> list[tuple[str, str]]:
    found = signup.open_profiles(get_session())
    return [(p.name, store.spec_of(p.current).title) for p in found]


def _titles() -> list[str]:
    return [title for _name, title in _choices()]


@bp.route("/", methods=["GET", "POST"])
def index() -> str | tuple[str, int] | Response:
    """Ask for an e-mail address, and send it a link.

    Returns:
        The form, or a redirect to the next instructions.
    """
    if request.method != "POST":
        return render_template("signup/index.html", email="", titles=_titles())
    email = inputs.line("email")
    if _too_many():
        error, status = _("Too many requests from your address. Try again in an hour."), 429
    else:
        try:
            signup.ask_registration(get_session(), email=email, language=str(get_locale()))
        except signup.SignupError as exc:
            get_session().rollback()
            if exc.code == "address":
                error, status = _("This is not an e-mail address AINECA can write to."), 400
            else:
                error, status = _("The message cannot be sent now. Try again later."), 503
        else:
            return redirect(url_for("signup.sent"), code=303)
    return render_template("signup/index.html", email=email, titles=_titles(), error=error), status


@bp.get("/sent")
def sent() -> str:
    """Say what to do next, whatever the address was.

    Returns:
        The page.
    """
    return render_template("signup/sent.html", hours=signup.LINK_HOURS)


def _load(secret: str) -> EmailConfirmation:
    found = signup.find(get_session(), secret)
    if found is None:
        # Still a 404, with a page that says what to do: the same for every reason.
        abort(make_response(render_template("signup/expired.html"), 404))
    return found


@bp.route("/<secret>", methods=["GET", "POST"])
def register(secret: str) -> str | tuple[str, int] | Response:
    """Create the account of whoever opened the link from the message.

    Args:
        secret: The link's secret.

    Returns:
        The form, or a redirect to the choice of a password and second factor.
    """
    confirmation = _load(secret)
    form = {key: inputs.line(key) for key in ("username", "display_name")}
    # Exactly one; several are refused, as none is, never cut down to one.
    values = inputs.several("profile", NAME)
    chosen = values[0] if len(values) == 1 else ""
    page = {"secret": secret, "email": confirmation.email, "form": form}
    if request.method != "POST":
        return render_template("signup/account.html", **page, profiles=_choices(), chosen=chosen)
    session = get_session()
    try:
        setup = signup.register(
            session, confirmation, actor=current_actor(), profile=chosen, **form
        )
    except accounts.AccountError as exc:
        session.rollback()
        error = {
            "username": _(
                "A user name has 1 to 64 lower-case letters, digits, dots, dashes or "
                "underscores, and starts with a letter or a digit."
            ),
            "exists": _("This user name is taken."),
            "display-name": _("This name is too long, or holds control or invisible characters."),
            "email-taken": _("An account has this address by now. Sign in to it."),
        }[exc.code]
    except signup.SignupError as exc:
        session.rollback()
        if exc.code == "profile":
            error = _("Choose one of the profiles offered.")
        elif exc.code == "closed":
            abort(404)  # as for every page here once it is closed
        else:
            error = _("An account has this address by now. Sign in to it.")
    else:
        session.commit()
        return redirect(url_for("auth.setup", secret=setup), code=303)
    answer = render_template(
        "signup/account.html", **page, profiles=_choices(), chosen=chosen, error=error
    )
    return answer, 400
