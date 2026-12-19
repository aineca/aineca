# SPDX-License-Identifier: GPL-3.0-or-later
"""Asking for a new setup link by e-mail, for a subscriber who never set up (ADR 0044)."""

from __future__ import annotations

from flask import Blueprint, abort, redirect, render_template, request, url_for
from flask_babel import get_locale
from flask_babel import gettext as _
from werkzeug.wrappers import Response

from aineca import signup
from aineca.auth import current_actor, current_user
from aineca.blueprints import _inputs as inputs
from aineca.blueprints.signup import too_many
from aineca.db import get_session

bp = Blueprint("setuplink", __name__, url_prefix="/setup-link")


@bp.before_request
def _only_when_allowed() -> Response | None:
    """Hide the pages while setup links do not go by e-mail, and from signed-in people."""
    if current_user() is not None:
        return redirect(url_for("public.index"))
    if not signup.setup_by_mail(get_session()):
        abort(404)
    return None


@bp.route("/", methods=["GET", "POST"])
def index() -> str | tuple[str, int] | Response:
    """Ask for an e-mail address, and send a setup link if an account waits there.

    Returns:
        The form, or a redirect to the next instructions, whatever the address.
    """
    if request.method != "POST":
        return render_template("setuplink/index.html", email="")
    email = inputs.line("email")
    if too_many("setup-link"):
        error, status = _("Too many requests from your address. Try again in an hour."), 429
    else:
        try:
            signup.ask_setup(
                get_session(), email=email, language=str(get_locale()), actor=current_actor()
            )
        except signup.SignupError as exc:
            get_session().rollback()
            if exc.code == "address":
                error, status = _("This is not an e-mail address AINECA can write to."), 400
            else:
                error, status = _("The message cannot be sent now. Try again later."), 503
        else:
            return redirect(url_for("setuplink.sent"), code=303)
    return render_template("setuplink/index.html", email=email, error=error), status


@bp.get("/sent")
def sent() -> str:
    """Say what to do next, whatever the address was.

    Returns:
        The page.
    """
    return render_template("setuplink/sent.html", hours=signup.SETUP_LINK_HOURS)
