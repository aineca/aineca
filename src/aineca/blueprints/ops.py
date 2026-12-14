# SPDX-License-Identifier: GPL-3.0-or-later
"""Operations endpoints: liveness, metrics and the configurable logo."""

from __future__ import annotations

from pathlib import Path

from flask import Blueprint, Response, abort, current_app, send_file, send_from_directory

from aineca import metrics

bp = Blueprint("ops", __name__)

LOGO_TYPES = {".png": "image/png", ".webp": "image/webp", ".svg": "image/svg+xml"}
# An SVG can carry scripts: serve it with a policy that forbids them.
SVG_POLICY = "default-src 'none'; style-src 'unsafe-inline'; sandbox"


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

    Returns:
        The metrics in the Prometheus text format.
    """
    return metrics.render()


@bp.get("/branding/logo")
def logo() -> Response:
    """Serve the logo shown at the top left of every page.

    ``LOGO_PATH`` names an operator-supplied PNG, WebP or SVG file; without it
    the built-in logo is served.

    Returns:
        The image.
    """
    configured: str = current_app.config["LOGO_PATH"]
    if not configured:
        static = Path(current_app.static_folder or "")
        response = send_from_directory(static / "img", "logo.svg", max_age=3600)
        response.headers["Content-Security-Policy"] = SVG_POLICY
        return response
    path = Path(configured)
    mimetype = LOGO_TYPES.get(path.suffix.lower())
    if mimetype is None or not path.is_file():
        current_app.logger.error("LOGO_PATH %s is not a PNG, WebP or SVG file", path)
        abort(404)
    response = send_file(path, mimetype=mimetype, max_age=3600)
    if mimetype == "image/svg+xml":
        response.headers["Content-Security-Policy"] = SVG_POLICY
    return response
