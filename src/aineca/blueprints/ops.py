# SPDX-License-Identifier: GPL-3.0-or-later
"""Operations endpoints: liveness, metrics, the configurable logo and the icon."""

from __future__ import annotations

from pathlib import Path

from flask import Blueprint, Response, abort, current_app, send_file, send_from_directory

from aineca import metrics
from aineca.blueprints import _inputs

bp = Blueprint("ops", __name__)

LOGO_TYPES = {".png": "image/png", ".webp": "image/webp", ".svg": "image/svg+xml"}
DEFAULT_LOGO = "aineca-logo.svg"
DEFAULT_LOGO_DARK = "aineca-logo-dark.svg"


@bp.get("/healthz")
def healthz() -> dict[str, str]:
    """Answer the liveness probe; dependencies are checked by /api/v1/health.

    Returns:
        ``{"status": "ok"}``.
    """
    return {"status": "ok"}


@bp.get("/metrics")
def prometheus_metrics() -> Response:
    """Expose Prometheus metrics. Restrict access at the reverse proxy.

    Only under the path written plainly, so that a proxy rule on that path
    cannot be passed by writing it another way.

    Returns:
        The metrics in the Prometheus text format.
    """
    if _inputs.path_as_sent() not in (None, "/metrics"):
        abort(404)
    return metrics.render()


@bp.get("/branding/logo")
def logo() -> Response:
    """Serve the logo shown at the top left of every page in the light theme.

    ``LOGO_PATH`` names an operator-supplied PNG, WebP or SVG file; without it
    the built-in ``aineca-logo.svg`` is served.

    Returns:
        The image.
    """
    return _logo_response(current_app.config["LOGO_PATH"], DEFAULT_LOGO)


@bp.get("/branding/logo-dark")
def logo_dark() -> Response:
    """Serve the logo shown at the top left of every page in the dark theme.

    ``LOGO_DARK_PATH`` names an operator-supplied file. Without it an
    operator-supplied ``LOGO_PATH`` serves both themes, so that a custom logo is
    never paired with the built-in one; with neither, the built-in
    ``aineca-logo-dark.svg`` is served.

    Returns:
        The image.
    """
    configured = current_app.config["LOGO_DARK_PATH"] or current_app.config["LOGO_PATH"]
    return _logo_response(configured, DEFAULT_LOGO_DARK)


@bp.get("/favicon.ico")
def favicon() -> Response:
    """Serve the icon at the root, where browsers and other clients look for it.

    Returns:
        The icon.
    """
    static = Path(current_app.static_folder or "")
    return send_from_directory(static / "img", "favicon.ico", max_age=86400)


def _logo_response(configured: str, default: str) -> Response:
    """Send an operator-supplied logo, or a built-in one.

    Args:
        configured: Path of the operator's file; empty for the built-in logo.
        default: File name of the built-in logo under ``static/img``.

    Returns:
        The image, with SVG sandboxed by its own policy.
    """
    if not configured:
        static = Path(current_app.static_folder or "")
        return send_from_directory(static / "img", default, max_age=3600)
    path = Path(configured)
    mimetype = LOGO_TYPES.get(path.suffix.lower())
    if mimetype is None or not path.is_file():
        current_app.logger.error("Logo %s is not a PNG, WebP or SVG file", path)
        abort(404)
    return send_file(path, mimetype=mimetype, max_age=3600)
