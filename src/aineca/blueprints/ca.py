# SPDX-License-Identifier: GPL-3.0-or-later
"""CA administration: hierarchy, profiles, key ceremonies and policies."""

from __future__ import annotations

from flask import Blueprint
from flask_babel import lazy_gettext as _l

from aineca.blueprints._placeholder import placeholder

bp = Blueprint("ca", __name__, url_prefix="/ca")


@bp.get("/")
def index() -> str:
    """Show the CA administration placeholder page.

    Returns:
        The page.
    """
    return placeholder(
        _l("Certification authority"),
        _l(
            "CA administrators manage the hierarchy of certification authorities "
            "and the profiles that certificates are issued under."
        ),
        [
            _l("Root and subordinate CAs, including an offline root"),
            _l("Certificate profiles with validation and versioning"),
            _l("Key ceremonies"),
        ],
    )
