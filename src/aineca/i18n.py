# SPDX-License-Identifier: GPL-3.0-or-later
"""Internationalisation: locale selection and Babel set-up."""

from __future__ import annotations

from flask import Flask, Response, request, url_for
from flask_babel import Babel, get_locale

from aineca.config import LANGUAGES

LANG_COOKIE = "aineca_lang"
LANG_COOKIE_MAX_AGE = 365 * 24 * 3600

babel = Babel()


def select_locale() -> str:
    """Choose the user interface language for the current request.

    The ``lang`` query parameter wins, then the language cookie, then the
    browser's ``Accept-Language`` header, then English.

    Returns:
        A code from :data:`aineca.config.LANGUAGES`.
    """
    from aineca.blueprints import _inputs  # noqa: PLC0415 (the blueprints load this module)

    asked, kept = _inputs.language(LANGUAGES, LANG_COOKIE)
    return asked or kept or _inputs.browser_language(LANGUAGES) or LANGUAGES[0]


def remember_language(response: Response) -> Response:
    """Store a language chosen with ``?lang=`` in a cookie.

    Args:
        response: The outgoing response.

    Returns:
        The same response.
    """
    from aineca.blueprints import _inputs  # noqa: PLC0415 (the blueprints load this module)

    lang, kept = _inputs.language(LANGUAGES, LANG_COOKIE)
    if lang is not None and kept != lang:
        response.set_cookie(
            LANG_COOKIE,
            lang,
            max_age=LANG_COOKIE_MAX_AGE,
            secure=True,
            httponly=True,
            samesite="Lax",
        )
    return response


def language_link(code: str) -> str:
    """The address of this page in another language, its arguments kept.

    Args:
        code: The language.

    Returns:
        The address; after a form post, the portal's, since that address
        takes posts only.
    """
    from aineca.blueprints import _inputs  # noqa: PLC0415 (the blueprints load this module)

    if request.method == "POST":
        return url_for("public.index", lang=code)
    return _inputs.same_page(lang=code)


def init_app(app: Flask) -> None:
    """Configure Flask-Babel on the application.

    Args:
        app: The application.
    """
    app.config.setdefault("BABEL_DEFAULT_LOCALE", LANGUAGES[0])
    app.config.setdefault("BABEL_TRANSLATION_DIRECTORIES", "translations")
    babel.init_app(app, locale_selector=select_locale)
    app.jinja_env.policies["ext.i18n.trimmed"] = True
    app.jinja_env.globals["LANGUAGES"] = LANGUAGES
    app.jinja_env.globals["get_locale"] = get_locale
    app.jinja_env.globals["language_link"] = language_link
    app.after_request(remember_language)
