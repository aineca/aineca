# SPDX-License-Identifier: GPL-3.0-or-later
"""Public portal: home page, registration, certificate download, GDPR self-service."""

from __future__ import annotations

from flask import Blueprint
from flask_babel import lazy_gettext as _l

from aineca.blueprints._placeholder import placeholder

bp = Blueprint("public", __name__)


@bp.get("/")
def index() -> str:
    """Show the portal's placeholder home page.

    Returns:
        The page.
    """
    return placeholder(
        _l("Public portal"),
        _l(
            "The portal is where people request certificates, download them, "
            "and manage their personal data."
        ),
        [
            _l("A home page that administrators write in Markdown"),
            _l("Certificate requests and downloads"),
            _l("Access, export and correction of your personal data"),
        ],
    )
