# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import re

from flask import Flask
from flask.testing import FlaskClient

from aineca.auth import public
from tests.conftest import make_app


def test_security_headers(client: FlaskClient) -> None:
    response = client.get("/")
    headers = response.headers
    assert headers["Strict-Transport-Security"].startswith("max-age=63072000")
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Referrer-Policy"] == "same-origin"
    assert headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert "camera=()" in headers["Permissions-Policy"]
    assert headers["Cache-Control"] == "no-store"


def test_csp_nonce_matches_script_tags(client: FlaskClient) -> None:
    response = client.get("/")
    csp = response.headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp
    nonce = re.search(r"'nonce-([^']+)'", csp)
    assert nonce is not None
    html = response.get_data(as_text=True)
    scripts = re.findall(r"<script[^>]*>", html)
    assert scripts
    for tag in scripts:
        assert f'nonce="{nonce.group(1)}"' in tag
        assert "src=" in tag  # no inline scripts


def test_nonce_changes_per_request(client: FlaskClient) -> None:
    first = client.get("/").headers["Content-Security-Policy"]
    second = client.get("/").headers["Content-Security-Policy"]
    assert first != second


def test_no_inline_styles_or_handlers(client: FlaskClient) -> None:
    html = client.get("/").get_data(as_text=True)
    assert "<style" not in html
    assert " style=" not in html
    assert not re.search(r"\son[a-z]+=", html)


def test_hsts_can_be_disabled() -> None:
    response = make_app(HSTS_MAX_AGE=0).test_client().get("/")
    assert "Strict-Transport-Security" not in response.headers


def test_csrf_rejects_post_without_token() -> None:
    app = make_app(DEMO_MODE=True)
    response = app.test_client().post("/admin/demo-job")
    assert response.status_code == 400
    assert "Error 400" in response.get_data(as_text=True)


def test_session_cookie_settings(app: Flask) -> None:
    assert app.config["SESSION_COOKIE_NAME"].startswith("__Host-")
    assert app.config["SESSION_COOKIE_SECURE"] is True
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"


def test_proxy_fix_trusts_configured_hops() -> None:
    app = make_app(PROXY_FIX_HOPS=1)

    @app.get("/_scheme")
    @public
    def scheme() -> str:
        from flask import request

        return request.scheme

    response = app.test_client().get("/_scheme", headers={"X-Forwarded-Proto": "https"})
    assert response.get_data(as_text=True) == "https"
