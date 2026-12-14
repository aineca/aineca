# SPDX-License-Identifier: GPL-3.0-or-later
"""Enrolment protocol endpoints: ACME, EST and SCEP (behind a feature flag)."""

from __future__ import annotations

from flask import Blueprint
from flask_babel import lazy_gettext as _l

from aineca.blueprints._placeholder import placeholder

bp = Blueprint("protocols", __name__, url_prefix="/protocols")


@bp.get("/")
def index() -> str:
    """Show the protocols placeholder page.

    Returns:
        The page.
    """
    return placeholder(
        _l("Enrolment protocols"),
        _l(
            "Devices and servers will be able to obtain and renew certificates "
            "automatically. No protocol is enabled yet."
        ),
        [
            _l("ACME, for web servers"),
            _l("EST, for devices with client certificates"),
            _l("SCEP, for older devices, off unless enabled"),
        ],
    )
