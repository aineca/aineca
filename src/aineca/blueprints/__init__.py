# SPDX-License-Identifier: GPL-3.0-or-later
"""Flask blueprints: one per role, plus help and operations endpoints."""

from __future__ import annotations

import datetime
import hashlib
from collections.abc import Callable
from typing import Any

from flask import Flask, current_app, jsonify, render_template, request
from flask_babel import gettext as _
from flask_babel import lazy_gettext as _l
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException
from werkzeug.wrappers import Response

from aineca import auth, security
from aineca.blueprints import (
    _numbers,
    account,
    admin,
    api,
    audit,
    authorities,
    ca,
    ca_profiles,
    helpdocs,
    my,
    officers,
    ops,
    profiles,
    protocols,
    public,
    ra,
    signin,
    signup,
    subscribers,
    users,
    validation,
)
from aineca.blueprints._pki_labels import KEY_TYPE_LABELS

# Navigation, in display order: (endpoint, label, permissions). An entry with
# permissions shows only to accounts holding one of them. Labels are lazy so
# they are translated per request.
NAVIGATION = (
    ("public.index", _l("Portal"), ()),
    ("authorities.index", _l("Authorities"), ()),
    ("my.index", _l("My certificates"), ("certificates.own",)),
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
        hint = _refused_form(error) if isinstance(error, CSRFError) else None
        return render_template("error.html", code=code, hint=hint), code

    return handle


def _refused_form(error: CSRFError) -> str:
    """Log why a form was refused, and say what to do about it.

    The log names the endpoint, not the path: a setup link's path holds its
    secret.

    Args:
        error: The refusal, from Flask-WTF or ``security.check_form_origin``.

    Returns:
        The advice for the error page.
    """
    reason = error.description or ""
    current_app.logger.warning(
        "form refused: %s (%s %s from %s)",
        reason,
        request.method,
        request.endpoint,
        request.remote_addr,
    )
    address = current_app.config["PUBLIC_URL"] or request.host_url.rstrip("/")
    if reason in {security.ORIGIN_MISSING, security.ORIGIN_WRONG}:
        return str(
            _(
                "The form was not sent from AINECA's address, %(address)s. Open AINECA "
                "at that address, reload the page and try again. If you did, the "
                "administrator should check the public_url setting and the reverse "
                "proxy.",
                address=address,
            )
        )
    return str(
        _(
            "The form's security token is missing or has expired. Reload the page "
            "and try again. If this happens again, your browser may not be keeping "
            "AINECA's session cookie: AINECA must be opened over HTTPS, at %(address)s.",
            address=address,
        )
    )


def _visible(permissions: tuple[str, ...]) -> bool:
    return not permissions or any(auth.can(p) for p in permissions)


def register(app: Flask) -> None:
    """Register every blueprint on the application.

    Args:
        app: The application.
    """
    _numbers.init_app(app)  # before any route
    for module in (
        public,
        authorities,
        validation,
        my,
        ra,
        subscribers,
        ca,
        ca_profiles,
        profiles,
        officers,
        admin,
        audit,
        users,
        account,
        signin,
        signup,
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
    app.jinja_env.filters["pki_key_type"] = KEY_TYPE_LABELS.__getitem__
    app.jinja_env.globals["sha256_hex"] = lambda data: hashlib.sha256(data).hexdigest()
    app.register_error_handler(HTTPException, _error_handler(rest.handle_http_exception))
