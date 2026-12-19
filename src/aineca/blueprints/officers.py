# SPDX-License-Identifier: GPL-3.0-or-later
"""Registration officers and their profiles, for CA administrators."""

from __future__ import annotations

from flask import Blueprint, abort, render_template
from werkzeug.wrappers import Response

from aineca import officers
from aineca.auth import accounts, current_actor
from aineca.auth.roles import RA
from aineca.blueprints import _inputs as inputs
from aineca.blueprints._done import redirect_done
from aineca.blueprints._pki_labels import officer_error
from aineca.db import get_session

bp = Blueprint("officers", __name__, url_prefix="/ca/officers")


def _page(error: str = "") -> str:
    session = get_session()
    listed = officers.list_all(session)
    profiles = officers.profiles_of_all(session, listed)
    return render_template(
        "ca/officers.html",
        officers=[(o, profiles[o.id]) for o in listed],
        every=officers.everywhere(session),
        error=error,
    )


@bp.get("/")
def index() -> str:
    """List the officers and the profiles each one decides under.

    Returns:
        The page.
    """
    return _page()


@bp.post("/<username>")
def update(username: str) -> Response | tuple[str, int]:
    """Attach an officer to every profile, or stop.

    Args:
        username: The user name.

    Returns:
        A redirect to the list, or the list with an error.
    """
    session = get_session()
    user = accounts.find(session, username)
    if user is None or RA not in user.role_names:
        abort(404)
    value = inputs.ticked("every_profile")
    try:
        officers.set_everywhere(session, user, actor=current_actor(), value=value)
    except officers.OfficerError as exc:
        session.rollback()
        return _page(officer_error(exc)), 409
    session.commit()
    return redirect_done("saved", "officers.index")
