# SPDX-License-Identifier: GPL-3.0-or-later
"""Flask blueprints: one per role, plus help and operations endpoints."""

from __future__ import annotations

import datetime
import hashlib
from collections.abc import Callable
from typing import Any

from flask import Flask, current_app, g, jsonify, render_template, request
from flask_babel import gettext as _
from flask_babel import lazy_gettext as _l
from flask_wtf.csrf import CSRFError
from gunicorn.http.errors import NoMoreData, ParseException
from sqlalchemy.exc import OperationalError
from werkzeug.exceptions import BadHost, HTTPException
from werkzeug.wrappers import Response

from aineca import auth, inputs, lookalikes, security
from aineca import signup as signup_rules
from aineca import subscribers as subscriber_rules
from aineca.blueprints import (
    _done,
    _inputs,
    _numbers,
    account,
    admin,
    api,
    audit,
    authorities,
    ca,
    ca_profiles,
    helpdocs,
    messages,
    my,
    officers,
    ops,
    profiles,
    protocols,
    public,
    ra,
    setuplink,
    signin,
    signup,
    subscribers,
    users,
    validation,
)
from aineca.blueprints._pki_labels import KEY_TYPE_LABELS, LOOKALIKE_FIELDS
from aineca.db import DatabaseNotConfiguredError, get_session
from aineca.models.auth import User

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

# The pages under each entry of the menu, by blueprint, besides the entry's own.
NAVIGATION_SECTIONS = {
    "ra.index": frozenset({"ra", "subscribers"}),
    "ca.index": frozenset({"ca", "ca_profiles", "profiles", "officers"}),
    "admin.index": frozenset({"admin", "audit", "users"}),
    "my.index": frozenset({"my"}),
    "authorities.index": frozenset({"authorities"}),
    "protocols.index": frozenset({"protocols"}),
}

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
        if "db_session" in g:
            # A failed statement leaves the transaction unusable: the page
            # below reads the account again, so the request's work is undone.
            g.db_session.rollback()
        if isinstance(error, BadHost) or not inputs.is_host(request.host):
            # Without a host, Flask makes no address, and no page can be shown.
            return Response(f"{code} {error.name}\n", mimetype="text/plain"), code, {}
        if isinstance(error, _inputs.RefusedInputError):
            _inputs.log_refusal(error)
        if auth.is_api_request():
            payload, status, headers = api_errors(error)
            headers = dict(headers or {})
            if status == 401:  # noqa: PLR2004
                headers["WWW-Authenticate"] = 'Bearer realm="AINECA"'
            return jsonify(payload), status, headers
        hint = None
        if isinstance(error, CSRFError):
            hint = _refused_form(error)
        elif isinstance(error, _inputs.RefusedInputError):
            hint = _(
                "The field “%(field)s” is too long, or holds characters that AINECA does not "
                "accept, such as control or invisible ones. They often come with a text "
                "that was copied. Go back, type it again and retry.",
                field=error.field,
            )
            if request.is_json:  # sent by a script of the page, which shows it
                return jsonify(error=hint), code, {}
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


def _setup_links_by_mail() -> bool:
    """Whether to offer a new setup link by e-mail; the page stays up without a database."""
    try:
        return signup_rules.setup_by_mail(get_session())
    except DatabaseNotConfiguredError:
        return False
    except OperationalError:
        current_app.logger.warning("the database is out of reach", exc_info=True)
        return False


def _subscriber_page(user: User) -> bool:
    """Whether the current account can open this account's subscriber page.

    Args:
        user: The account, such as the holder of a certificate.

    Returns:
        False when it is no longer a subscriber, or not one the officer sees.
    """
    officer = auth.current_user()
    if officer is None or not auth.can("subscribers.manage"):
        return False
    return subscriber_rules.find(get_session(), user.username, officer) is not None


def _nav_current(endpoint: str) -> str:
    """How a menu entry relates to the current page, for ``aria-current``.

    Args:
        endpoint: The entry's page.

    Returns:
        ``page`` for the entry's own page, ``true`` for a page of its section,
        or an empty text.
    """
    if request.endpoint == endpoint:
        return "page"
    return "true" if request.blueprint in NAVIGATION_SECTIONS.get(endpoint, ()) else ""


def _visible(permissions: tuple[str, ...]) -> bool:
    if permissions == (auth.OWN,):
        return auth.holds_certificates()
    return not permissions or any(auth.can(p) for p in permissions)


def prepare(app: Flask) -> None:
    """Install the checks that come before everything else.

    Args:
        app: The application.
    """
    _inputs.prepare(app)


def register(app: Flask) -> None:
    """Register every blueprint on the application.

    Args:
        app: The application.
    """
    _inputs.init_app(app)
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
        messages,
        audit,
        users,
        account,
        signin,
        signup,
        setuplink,
        protocols,
        helpdocs,
        ops,
    ):
        app.register_blueprint(module.bp)
    rest = api.init_app(app)
    app.jinja_env.globals["NAVIGATION"] = NAVIGATION
    app.jinja_env.globals["nav_visible"] = _visible
    app.jinja_env.globals["nav_current"] = _nav_current
    app.jinja_env.globals["subscriber_page"] = _subscriber_page
    app.jinja_env.globals["setup_links_by_mail"] = _setup_links_by_mail
    app.jinja_env.globals["last_done"] = _done.last
    app.jinja_env.globals["help_section"] = helpdocs.section_for
    app.jinja_env.globals["utc_zone"] = datetime.UTC
    app.jinja_env.filters["pki_key_type"] = KEY_TYPE_LABELS.__getitem__
    app.jinja_env.filters["lookalikes"] = lookalikes.in_identity
    app.jinja_env.filters["account_lookalikes"] = lookalikes.in_account
    app.jinja_env.filters["lookalike_field"] = LOOKALIKE_FIELDS.__getitem__
    app.jinja_env.globals["sha256_hex"] = lambda data: hashlib.sha256(data).hexdigest()
    handle = _error_handler(rest.handle_http_exception)
    app.register_error_handler(HTTPException, handle)

    def broken_body(_error: Exception) -> Any:
        return handle(_inputs.RefusedInputError("body", "not a valid HTTP body"))

    # Gunicorn reads a chunked body when a view asks for it, and fails only then.
    app.register_error_handler(ParseException, broken_body)
    app.register_error_handler(NoMoreData, broken_body)
