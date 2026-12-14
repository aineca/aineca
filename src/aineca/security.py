# SPDX-License-Identifier: GPL-3.0-or-later
"""HTTP security headers, Content Security Policy nonces and CSRF protection."""

from __future__ import annotations

import secrets

from flask import Flask, Response, g
from flask_wtf.csrf import CSRFProtect

csrf = CSRFProtect()

PERMISSIONS_POLICY = (
    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), "
    "microphone=(), payment=(), usb=(), interest-cohort=()"
)
# Policy for SVG documents (logos, icons): an SVG can carry scripts, so none may
# run and the document is sandboxed; its own inline <style> may apply, which the
# icon needs to follow the system's dark mode. Nothing can be loaded.
SVG_POLICY = "default-src 'none'; style-src 'unsafe-inline'; sandbox"


def csp_nonce() -> str:
    """Return the Content Security Policy nonce of the current request.

    Returns:
        A random, URL-safe nonce, generated once per request.
    """
    if "csp_nonce" not in g:
        g.csp_nonce = secrets.token_urlsafe(18)
    nonce: str = g.csp_nonce
    return nonce


def content_security_policy(nonce: str) -> str:
    """Build the strict Content Security Policy for HTML responses.

    Scripts load only from tags carrying the request's nonce; there is no inline
    script or style anywhere in the application.

    Args:
        nonce: The request's nonce.

    Returns:
        The header value.
    """
    return "; ".join(
        [
            "default-src 'none'",
            f"script-src 'nonce-{nonce}' 'strict-dynamic'",
            "style-src 'self'",
            "img-src 'self'",
            "font-src 'none'",
            "connect-src 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
            "object-src 'none'",
            "manifest-src 'self'",
        ]
    )


def set_security_headers(response: Response) -> Response:
    """Add security headers to every response.

    A view may set its own ``Content-Security-Policy``; it is kept. SVG
    responses get ``SVG_POLICY`` instead of the page policy.

    Args:
        response: The outgoing response.

    Returns:
        The same response, with headers added.
    """
    from flask import current_app  # noqa: PLC0415

    headers = response.headers
    if response.mimetype == "image/svg+xml":
        headers.setdefault("Content-Security-Policy", SVG_POLICY)
    else:
        headers.setdefault("Content-Security-Policy", content_security_policy(csp_nonce()))
    max_age = current_app.config["HSTS_MAX_AGE"]
    if max_age:
        headers["Strict-Transport-Security"] = f"max-age={max_age}; includeSubDomains"
    headers["X-Content-Type-Options"] = "nosniff"
    headers["X-Frame-Options"] = "DENY"
    headers["Referrer-Policy"] = "same-origin"
    headers["Permissions-Policy"] = PERMISSIONS_POLICY
    headers["Cross-Origin-Opener-Policy"] = "same-origin"
    headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if response.mimetype == "text/html":
        headers.setdefault("Cache-Control", "no-store")
    return response


def init_app(app: Flask) -> None:
    """Register CSRF protection, the nonce helper and the header hook.

    Args:
        app: The application.
    """
    csrf.init_app(app)
    app.after_request(set_security_headers)
    app.jinja_env.globals["csp_nonce"] = csp_nonce
