# SPDX-License-Identifier: GPL-3.0-or-later
"""AINECA (Ancre Is Not EjbCA), a web PKI."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from flask import Flask

__version__ = "0.1.0.dev43"


def create_app(overrides: Mapping[str, Any] | None = None) -> Flask:
    """Create and configure the AINECA web application.

    Args:
        overrides: Settings that win over the file and the environment; meant
            for tests.

    Returns:
        The configured Flask application.
    """
    # Imports are local so that importing the package stays cheap and free of
    # side effects (the signer imports it too).
    from aineca import auth, blueprints, db, i18n, metrics, security  # noqa: PLC0415
    from aineca.config import load_settings  # noqa: PLC0415
    from aineca.logsecrets import HideSecrets  # noqa: PLC0415
    from aineca.proxies import TrustedProxies  # noqa: PLC0415

    app = Flask(__name__)
    # A request that fails is logged with its path, which may be a one-time link.
    app.logger.addFilter(HideSecrets())
    app.config.from_mapping(load_settings(overrides))
    app.config.update(
        SESSION_COOKIE_NAME="__Host-aineca_session",
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PREFERRED_URL_SCHEME="https",
        MAX_CONTENT_LENGTH=1024 * 1024,
        JSON_SORT_KEYS=False,
    )
    # Always wrapped: forwarded headers are removed even when no proxy is trusted.
    app.wsgi_app = TrustedProxies(  # type: ignore[method-assign]
        app.wsgi_app, app.config["TRUSTED_PROXIES"]
    )

    from aineca.audit import syslog  # noqa: PLC0415
    from aineca.config import ConfigError  # noqa: PLC0415

    try:
        syslog.configure(app.config)
    except syslog.SyslogConfigError as exc:
        raise ConfigError(str(exc)) from exc
    blueprints.prepare(app)
    security.init_app(app)
    i18n.init_app(app)
    db.init_app(app)
    metrics.init_app(app)
    auth.init_app(app)
    blueprints.register(app)
    return app
