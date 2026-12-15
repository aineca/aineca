# SPDX-License-Identifier: GPL-3.0-or-later
"""Flask blueprints: one per role, plus help and operations endpoints."""

from __future__ import annotations

import datetime
import hashlib

from flask import Flask, render_template
from flask_babel import lazy_gettext as _l
from werkzeug.exceptions import HTTPException

from aineca.blueprints import admin, api, audit, ca, helpdocs, ops, protocols, public, ra

# Navigation, in display order: (endpoint, label). Labels are lazy so they are
# translated per request.
NAVIGATION = (
    ("public.index", _l("Portal")),
    ("ra.index", _l("Registration")),
    ("ca.index", _l("Certification")),
    ("admin.index", _l("Administration")),
    ("api.index", _l("API")),
    ("protocols.index", _l("Protocols")),
)


def _render_error(error: HTTPException) -> tuple[str, int]:
    """Render an HTTP error page in the user's language.

    Args:
        error: The HTTP error.

    Returns:
        The page and its status code.
    """
    code = error.code or 500
    return render_template("error.html", code=code), code


def register(app: Flask) -> None:
    """Register every blueprint on the application.

    Args:
        app: The application.
    """
    for module in (public, ra, ca, admin, audit, protocols, helpdocs, ops):
        app.register_blueprint(module.bp)
    api.init_app(app)
    app.jinja_env.globals["NAVIGATION"] = NAVIGATION
    app.jinja_env.globals["help_section"] = helpdocs.section_for
    app.jinja_env.globals["utc_zone"] = datetime.UTC
    app.jinja_env.globals["sha256_hex"] = lambda data: hashlib.sha256(data).hexdigest()
    app.register_error_handler(HTTPException, _render_error)
