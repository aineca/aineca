# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import re

import pytest
from flask import Flask, jsonify, render_template_string
from flask.testing import FlaskClient
from flask_wtf.csrf import CSRFError

from aineca.blueprints import _refused_form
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


def test_api_answers_are_kept_by_no_cache(client: FlaskClient) -> None:
    for path in ("/api/v1/health", "/api/v1/me"):
        response = client.get(path)
        assert response.mimetype == "application/json", path
        assert response.headers["Cache-Control"] == "no-store", path


def test_json_answer_keeps_its_own_cache_rule() -> None:
    app = make_app()
    with app.test_request_context("/"):
        response = jsonify({"public": True})
        response.headers["Cache-Control"] = "max-age=60"
        assert app.process_response(response).headers["Cache-Control"] == "max-age=60"
        assert app.process_response(jsonify({})).headers["Cache-Control"] == "no-store"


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


def test_hsts_may_leave_the_names_below() -> None:
    assert (
        make_app().test_client().get("/").headers["Strict-Transport-Security"]
        == "max-age=63072000; includeSubDomains"
    )
    response = make_app(HSTS_SUBDOMAINS=False, HSTS_MAX_AGE=86400).test_client().get("/")
    assert response.headers["Strict-Transport-Security"] == "max-age=86400"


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


PUBLIC = "https://pki.example.org"
FORM_PAGE = "/_form"


def _form_app(**overrides: object) -> Flask:
    app = make_app(**overrides)

    @app.route(FORM_PAGE, methods=["GET", "POST"])
    def form() -> str:
        return render_template_string("{{ csrf_token() }}")

    form.aineca_public = True  # type: ignore[attr-defined]
    return app


def _post(app: Flask, base: str = "https://backend.internal", **headers: str) -> tuple[int, str]:
    client = app.test_client()
    token = client.get(FORM_PAGE, base_url=base).get_data(as_text=True)
    response = client.post(FORM_PAGE, base_url=base, data={"csrf_token": token}, headers=headers)
    return response.status_code, response.get_data(as_text=True)


def test_form_from_the_public_address_whatever_the_host() -> None:
    # A proxy in front (NetBird) sends the backend's address as Host.
    app = _form_app(PUBLIC_URL=PUBLIC)
    assert _post(app, Referer=f"{PUBLIC}/setup/x")[0] != 400
    assert _post(app, Origin=PUBLIC)[0] != 400
    assert _post(app, Origin="https://PKI.example.org:443")[0] != 400


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Referer": "https://evil.example/form"},
        {"Origin": "https://evil.example", "Referer": f"{PUBLIC}/x"},
        {"Origin": "null"},
        {"Referer": "http://pki.example.org/x"},
        {"Referer": "https://pki.example.org:8443/x"},
    ],
)
def test_form_from_elsewhere_is_refused(
    headers: dict[str, str], caplog: pytest.LogCaptureFixture
) -> None:
    app = _form_app(PUBLIC_URL=PUBLIC)
    status, html = _post(app, **headers)
    assert status == 400
    assert "was not sent from AINECA&#39;s address, https://pki.example.org" in html
    assert any("form refused" in r.getMessage() for r in caplog.records)


def test_without_public_url_https_checks_the_host() -> None:
    app = _form_app()
    assert _post(app, "http://backend.internal")[0] != 400  # plain HTTP: no origin check
    https = "https://pki.example.org"
    assert _post(app, https, Referer=f"{https}/form")[0] != 400
    assert _post(app, https, Referer="https://other.example/form")[0] == 400


def test_lost_session_cookie_is_explained(caplog: pytest.LogCaptureFixture) -> None:
    app = _form_app(PUBLIC_URL=PUBLIC)
    client = app.test_client()
    token = client.get(FORM_PAGE).get_data(as_text=True)
    client.delete_cookie(app.config["SESSION_COOKIE_NAME"])
    response = client.post(FORM_PAGE, data={"csrf_token": token}, headers={"Origin": PUBLIC})
    assert response.status_code == 400
    assert "must be opened over HTTPS, at https://pki.example.org" in response.get_data(
        as_text=True
    )
    record = next(r for r in caplog.records if "form refused" in r.getMessage())
    assert "session token is missing" in record.getMessage()


def test_refusal_log_hides_the_path(monkeypatch: pytest.MonkeyPatch) -> None:
    # A setup link's path holds its secret: the log names the endpoint.
    app = make_app(PUBLIC_URL=PUBLIC)
    with app.test_request_context("/setup/s3cret", method="POST"):
        logged: list[str] = []
        # The logger is every application's: put back after the test.
        monkeypatch.setattr(app.logger, "warning", lambda msg, *args: logged.append(msg % args))
        _refused_form(CSRFError("The CSRF token is missing."))
    assert logged
    assert "s3cret" not in logged[0]
