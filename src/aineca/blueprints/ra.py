# SPDX-License-Identifier: GPL-3.0-or-later
"""Registration authority: request validation, approvals and revocation requests."""

from __future__ import annotations

from flask import Blueprint
from flask_babel import lazy_gettext as _l

from aineca.blueprints._placeholder import placeholder

bp = Blueprint("ra", __name__, url_prefix="/ra")


@bp.get("/")
def index() -> str:
    """Show the registration authority's placeholder page.

    Returns:
        The page.
    """
    return placeholder(
        _l("Registration authority"),
        _l(
            "Registration officers check certificate requests against their "
            "profiles and approve or reject them."
        ),
        [
            _l("Queue of requests waiting for approval"),
            _l("Approval workflows, with two-person approval where required"),
            _l("Revocation requests"),
        ],
    )
