# SPDX-License-Identifier: GPL-3.0-or-later
"""HTTP security headers, Content Security Policy nonces and CSRF protection."""

from __future__ import annotations

import secrets
import urllib.parse
from typing import Final

from flask import Flask, Request, Response, current_app, g, request
from flask_wtf.csrf import CSRFError, CSRFProtect

from aineca import proxies

csrf = CSRFProtect()

# Reasons for refusing a form whose token is valid (see check_form_origin).
ORIGIN_MISSING = "The form was sent without an Origin or Referer header."
ORIGIN_WRONG = "The form was not sent from the public address."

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
        below = "; includeSubDomains" if current_app.config["HSTS_SUBDOMAINS"] else ""
        headers["Strict-Transport-Security"] = f"max-age={max_age}{below}"
    headers["X-Content-Type-Options"] = "nosniff"
    headers["X-Frame-Options"] = "DENY"
    headers["Referrer-Policy"] = "same-origin"
    headers["Permissions-Policy"] = PERMISSIONS_POLICY
    headers["Cross-Origin-Opener-Policy"] = "same-origin"
    headers["Cross-Origin-Resource-Policy"] = "same-origin"
    # Pages and API answers may carry personal data or one-time links: kept
    # by no cache. Public files (CRLs, certificates, OCSP) set their own.
    if response.mimetype in {"text/html", "application/json"}:
        headers.setdefault("Cache-Control", "no-store")
    return response


def _origin(url: str) -> tuple[str, str, int | None] | None:
    """The scheme, host and port of a URL, the port made explicit.

    Args:
        url: An absolute URL, or the value of an ``Origin`` header.

    Returns:
        The origin, or None when ``url`` has none (such as ``null``).
    """
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
        if port is None:
            port = {"https": 443, "http": 80}.get(parts.scheme)
    except ValueError:
        return None
    if not parts.scheme or not parts.hostname:
        return None
    return parts.scheme, parts.hostname.lower(), port


def check_form_origin() -> None:
    """Refuse a form sent from anywhere but AINECA's own address.

    Flask-WTF has checked the form's token (``g.csrf_valid``); this checks
    where the form was sent from. The address is ``PUBLIC_URL`` when it is
    set, never the ``Host`` header, which a proxy in front may rewrite (the
    NetBird proxy, for one, sends the backend's address). Without
    ``PUBLIC_URL``, HTTPS requests are checked against ``Host``, as
    Flask-WTF does, and plain HTTP ones are not.

    Raises:
        CSRFError: If the ``Origin`` (or else ``Referer``) header is missing or
            names another address.
    """
    if not g.get("csrf_valid"):
        return
    expected = _own_origin()
    if expected is None:
        return
    from aineca.blueprints import _inputs  # noqa: PLC0415 (the blueprints load this module)

    sent = _inputs.origin() or _inputs.referrer()
    if not sent:
        raise CSRFError(ORIGIN_MISSING)
    if _origin(sent) != expected:
        raise CSRFError(ORIGIN_WRONG)


def _own_origin() -> tuple[str, str, int | None] | None:
    """AINECA's own origin: ``PUBLIC_URL``, else the address of an HTTPS request.

    On the mTLS listener it is that listener's address, never ``PUBLIC_URL``:
    no page of AINECA is served there.

    Returns:
        The origin, or None for plain HTTP without ``PUBLIC_URL``.
    """
    if proxies.on_mtls_listener(request.environ):
        # Only compared with Origin; gunicorn checked the TLS name.
        return _origin(f"https://{request.host}")  # nosemgrep: tainted-url-host
    public = current_app.config["PUBLIC_URL"]
    if public:
        return _origin(public)
    if request.is_secure:
        # Only compared with Origin, never used as an address to go to.
        return _origin(f"https://{request.host}")  # nosemgrep: tainted-url-host
    return None


def is_foreign_origin(sent: str) -> bool:
    """Tell whether an ``Origin`` header names another site than AINECA.

    Args:
        sent: The header's value.

    Returns:
        ``True`` for any other origin, ``null`` included; ``False`` for
        AINECA's own, or when AINECA cannot know its own (plain HTTP without
        ``PUBLIC_URL``, as in development), where ``Sec-Fetch-Site`` alone
        is checked.
    """
    expected = _own_origin()
    return expected is not None and _origin(sent) != expected


# Requests larger than MAX_CONTENT_LENGTH, by endpoint and method: CRLs made in a
# ceremony, up to revocation.MAX_CRL, with room for the rest of the form. The
# sample proxy configurations allow the same on these paths.
LARGER_REQUESTS: Final = {
    ("ca.import_crl", "POST"): 17 * 1024 * 1024,
    ("authorities-api.AuthorityCRL", "PUT"): 17 * 1024 * 1024,
}


class SizedRequest(Request):
    """A request whose size limit depends on its route (``LARGER_REQUESTS``).

    The route is known before anything reads the body, so the limit holds for
    every reader, the CSRF check included, whatever their order.
    """

    @property
    def max_content_length(self) -> int | None:
        """The most bytes this request may carry."""
        if self._max_content_length is not None:
            return self._max_content_length
        larger = LARGER_REQUESTS.get((self.endpoint or "", self.method))
        return larger if larger is not None else super().max_content_length

    @max_content_length.setter
    def max_content_length(self, value: int | None) -> None:
        Request.max_content_length.fset(self, value)  # type: ignore[attr-defined]


def init_app(app: Flask) -> None:
    """Register CSRF protection, the nonce helper and the header hook.

    Args:
        app: The application.
    """
    # Flask-WTF's own Referer check compares with the Host header: replaced by
    # check_form_origin, which runs right after the token check.
    app.config["WTF_CSRF_SSL_STRICT"] = False
    app.request_class = SizedRequest
    csrf.init_app(app)
    app.before_request(check_form_origin)
    app.after_request(set_security_headers)
    app.jinja_env.globals["csp_nonce"] = csp_nonce
