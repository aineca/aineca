# SPDX-License-Identifier: GPL-3.0-or-later
"""Public portal: the home page."""

from __future__ import annotations

from flask import Blueprint, render_template

from aineca import mail, signup
from aineca.db import get_session

bp = Blueprint("public", __name__)


@bp.get("/")
def index() -> str:
    """Show the portal's home page.

    Returns:
        The page.
    """
    # Without outgoing e-mail, the page needs no database.
    registration_open = mail.ready() and signup.is_open(get_session())
    return render_template("portal.html", registration_open=registration_open)
