# SPDX-License-Identifier: GPL-3.0-or-later
"""Flask blueprints: one per role, plus help and operations endpoints."""

from __future__ import annotations

import datetime
import hashlib
from collections.abc import Callable
from typing import Any

from flask import Flask, jsonify, render_template
from flask_babel import lazy_gettext as _l
from werkzeug.exceptions import HTTPException
from werkzeug.wrappers import Response

from aineca import auth
from aineca.blueprints import (
    account,
    admin,
    api,
    audit,
    ca,
    helpdocs,
    ops,
    protocols,
    public,
    ra,
    signin,
    users,
)

# Navigation, in display order: (endpoint, label, permissions). An entry with
# permissions shows only to accounts holding one of them. Labels are lazy so
# they are translated per request.
NAVIGATION = (
    ("public.index", _l("Portal"), ()),
    ("ra.index", _l("Registration"), ("ra.access",)),
    ("ca.index", _l("Certification"), ("ca.access",)),
    ("admin.index", _l("Administration"), admin.AREA_PERMISSIONS),
    ("api.index", _l("API"), ()),
    ("protocols.index", _l("Protocols"), ()),
)

ApiErrorHandler = Callable[[HTTPException], tuple[dict[str, Any], int, dict[str, str]]]


def _error_handler(api_errors: ApiErrorHandler) -> Callable[[HTTPException], Any]:
    """Answer errors in JSON for the REST API, with a page elsewhere.

    Args:
        api_errors: flask-smorest's JSON error handler.

    Returns:
        The handler.
    """

    def handle(error: HTTPException) -> tuple[str, int] | tuple[Response, int, dict[str, str]]:
        code = error.code or 500
        if auth.is_api_request():
            payload, status, headers = api_errors(error)
            headers = dict(headers or {})
            if status == 401:  # noqa: PLR2004
                headers["WWW-Authenticate"] = 'Bearer realm="AINECA"'
            return jsonify(payload), status, headers
        return render_template("error.html", code=code), code

    return handle


def _visible(permissions: tuple[str, ...]) -> bool:
    return not permissions or any(auth.can(p) for p in permissions)


def register(app: Flask) -> None:
    """Register every blueprint on the application.

    Args:
        app: The application.
    """
    for module in (
        public,
        ra,
        ca,
        admin,
        audit,
        users,
        account,
        signin,
        protocols,
        helpdocs,
        ops,
    ):
        app.register_blueprint(module.bp)
    rest = api.init_app(app)
    app.jinja_env.globals["NAVIGATION"] = NAVIGATION
    app.jinja_env.globals["nav_visible"] = _visible
    app.jinja_env.globals["help_section"] = helpdocs.section_for
    app.jinja_env.globals["utc_zone"] = datetime.UTC
    app.jinja_env.globals["sha256_hex"] = lambda data: hashlib.sha256(data).hexdigest()
    app.register_error_handler(HTTPException, _error_handler(rest.handle_http_exception))
