# SPDX-License-Identifier: GPL-3.0-or-later
"""Public portal: the home page."""

from __future__ import annotations

from flask import Blueprint, current_app, render_template
from sqlalchemy.exc import OperationalError

from aineca import signup
from aineca.db import DatabaseNotConfiguredError, get_session

bp = Blueprint("public", __name__)


def _registration_open() -> bool:
    """Whether to offer registration; the page stays up without a database."""
    try:
        return signup.is_open(get_session())
    except DatabaseNotConfiguredError:
        return False
    except OperationalError:
        current_app.logger.warning("the database is out of reach", exc_info=True)
        return False


@bp.get("/")
def index() -> str:
    """Show the portal's home page.

    Returns:
        The page.
    """
    return render_template("portal.html", registration_open=_registration_open())
