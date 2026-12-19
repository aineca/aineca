# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from flask import Flask
from flask.testing import FlaskClient

from tests.conftest import make_app

ROOT = Path(__file__).resolve().parents[2]


def test_openapi_spec(client: FlaskClient) -> None:
    spec = client.get("/api/openapi.json").get_json()
    assert spec["openapi"] == "3.1.0"
    assert spec["info"]["license"]["identifier"] == "GPL-3.0-or-later"
    assert "/api/v1/health" in spec["paths"]
    about = spec["info"]["description"]
    assert "own mTLS address: a reverse proxy never passes certificates on" in about
    assert "A token acts with the roles it was given that its account still holds" in about


def test_committed_spec_is_current(app: Flask, tmp_path: Path) -> None:
    """docs/openapi.json must match the code; regenerate it when the API changes."""
    out = tmp_path / "openapi.json"
    result = app.test_cli_runner().invoke(args=["openapi", "write", "--format=json", str(out)])
    assert result.exit_code == 0, result.output
    committed = json.loads((ROOT / "docs" / "openapi.json").read_text())
    assert json.loads(out.read_text()) == committed, (
        "docs/openapi.json is out of date: run "
        "'flask --app aineca openapi write --format=json docs/openapi.json'"
    )


def test_health_degraded_without_services() -> None:
    app = make_app(REDIS_URL="redis://127.0.0.1:1/0")
    response = app.test_client().get("/api/v1/health")
    assert response.status_code == 503
    assert response.get_json() == {"database": False, "queue": False, "status": "degraded"}


def test_api_is_exempt_from_csrf(client: FlaskClient) -> None:
    # A POST without a CSRF token reaches the API (405), not the CSRF check (400).
    assert client.post("/api/v1/health").status_code == 405


@pytest.mark.services
def test_health_ok_with_services(service_app: Flask) -> None:
    response = service_app.test_client().get("/api/v1/health")
    assert response.status_code == 200
    assert response.get_json() == {"database": True, "queue": True, "status": "ok"}


def test_reference_page_describes_every_call(client: FlaskClient) -> None:
    spec = client.get("/api/openapi.json").get_json()
    html = client.get("/api/").get_data(as_text=True)
    calls = sum(len(set(item) - {"parameters"}) for item in spec["paths"].values())
    assert calls > 40
    assert html.count('<details class="api-call"') == calls
    assert 'id="post-api-v1-my-requests"' in html
    assert "Role needed: Subscriber." in html
    assert "Open to anyone, without a token." in html


def test_reference_names_the_role_of_each_method(app: Flask) -> None:
    from aineca.blueprints import _api_reference, api

    with app.test_request_context():
        calls = {
            (o.method, o.path): [str(r) for r in o.roles]
            for g in _api_reference.groups(api._spec())
            for o in g.operations
        }
    assert calls["GET", "/api/v1/users"] == ["Administrator", "Auditor"]
    assert calls["POST", "/api/v1/users"] == ["Administrator"]
    assert calls["POST", "/api/v1/subscribers"] == ["Registration officer"]
    assert calls["GET", "/api/v1/me"] == []


def test_every_api_call_is_exempt_from_csrf(app: Flask) -> None:
    """Without it, every POST would be refused: API calls have no form token."""
    client = app.test_client()
    assert app.config["WTF_CSRF_ENABLED"]
    checked = 0
    for rule in app.url_map.iter_rules():
        if rule.rule.startswith("/api/v1/") and rule.methods and "POST" in rule.methods:
            path = re.sub(r"<[^>]+>", "1", rule.rule)
            # Registering a certificate needs no account: the empty body is refused.
            expected = 422 if path == "/api/v1/certificate-registrations" else 401
            sent = client.post(path, content_type="application/json")
            assert sent.status_code == expected, path
            checked += 1
    assert checked > 12
