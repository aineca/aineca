# SPDX-License-Identifier: GPL-3.0-or-later
"""Public portal: the home page."""

from __future__ import annotations

from flask import Blueprint, render_template

bp = Blueprint("public", __name__)


@bp.get("/")
def index() -> str:
    """Show the portal's home page.

    Returns:
        The page.
    """
    return render_template("portal.html")
