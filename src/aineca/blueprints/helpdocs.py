# SPDX-License-Identifier: GPL-3.0-or-later
"""In-app user documentation, rendered from Markdown in docs/user/<lang>/."""

from __future__ import annotations

import re
from pathlib import Path

from flask import Blueprint, abort, current_app, render_template
from flask_babel import get_locale
from werkzeug.exceptions import NotFound

from aineca.config import LANGUAGES
from aineca.markdown import render
from aineca.paths import data_dir

bp = Blueprint("help", __name__, url_prefix="/help")

PAGE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

# Which help page the header's help link opens, by blueprint.
SECTION_FOR_BLUEPRINT = {
    "public": "portal",
    "authorities": "portal",
    "validation": "portal",
    "my": "portal",
    "ra": "ra",
    "subscribers": "ra",
    "ca": "ca",
    "ca_profiles": "ca",
    "profiles": "ca",
    "officers": "ca",
    "admin": "admin",
    "audit": "admin",
    "users": "admin",
    "messages": "admin",
    "account": "account",
    "auth": "account",
    "signup": "account",
    "setuplink": "account",
    "api": "api",
    "protocols": "protocols",
}


def docs_root() -> Path:
    """Return the directory holding the user documentation.

    Returns:
        ``HELP_DOCS_DIR`` if set, else the packaged ``docs/user``.
    """
    configured: str = current_app.config["HELP_DOCS_DIR"]
    return Path(configured) if configured else data_dir("docs/user")


def section_for(blueprint: str | None) -> str:
    """Return the help page for a blueprint.

    Args:
        blueprint: The blueprint name, or ``None``.

    Returns:
        The page name, ``index`` when there is no specific page.
    """
    return SECTION_FOR_BLUEPRINT.get(blueprint or "", "index")


@bp.get("/", defaults={"page": "index"})
@bp.get("/<page>")
def show(page: str) -> str:
    """Show a help page in the user's language, falling back to English.

    Args:
        page: The page name: lower-case letters, digits and hyphens.

    Returns:
        The rendered page.
    """
    if not PAGE_NAME.fullmatch(page):
        abort(404)
    root = docs_root()
    lang = str(get_locale() or LANGUAGES[0])
    for candidate in dict.fromkeys((lang, LANGUAGES[0])):
        path = root / candidate / f"{page}.md"
        if path.is_file():
            body = render(path.read_text(encoding="utf-8"))
            return render_template("help.html", body=body, page=page)
    raise NotFound
