# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import json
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
