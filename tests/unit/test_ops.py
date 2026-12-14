# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path

import pytest
from flask.testing import FlaskClient

from tests.conftest import make_app


def test_healthz(client: FlaskClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}


def test_metrics_count_requests(client: FlaskClient) -> None:
    client.get("/healthz")
    response = client.get("/metrics")
    assert response.status_code == 200
    assert response.mimetype == "text/plain"
    body = response.get_data(as_text=True)
    assert 'aineca_http_requests_total{endpoint="ops.healthz",method="GET",status="200"}' in body
    assert "aineca_http_request_duration_seconds_bucket" in body


def test_metrics_multiprocess_mode(
    client: FlaskClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROMETHEUS_MULTIPROC_DIR", str(tmp_path))
    response = client.get("/metrics")
    assert response.status_code == 200


def test_default_logo_is_sandboxed(client: FlaskClient) -> None:
    response = client.get("/branding/logo")
    assert response.status_code == 200
    assert response.mimetype == "image/svg+xml"
    assert "sandbox" in response.headers["Content-Security-Policy"]


def test_configured_png_logo(tmp_path: Path) -> None:
    logo = tmp_path / "logo.png"
    logo.write_bytes(b"\x89PNG\r\n\x1a\n")
    response = make_app(LOGO_PATH=str(logo)).test_client().get("/branding/logo")
    assert response.status_code == 200
    assert response.mimetype == "image/png"
    assert "sandbox" not in response.headers["Content-Security-Policy"]


def test_configured_svg_logo_is_sandboxed(tmp_path: Path) -> None:
    logo = tmp_path / "logo.svg"
    logo.write_text('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>')
    response = make_app(LOGO_PATH=str(logo)).test_client().get("/branding/logo")
    assert response.mimetype == "image/svg+xml"
    assert "sandbox" in response.headers["Content-Security-Policy"]


@pytest.mark.parametrize("name", ["logo.gif", "missing.png"])
def test_unusable_logo_is_not_served(tmp_path: Path, name: str) -> None:
    if name.endswith(".gif"):
        (tmp_path / name).write_bytes(b"GIF89a")
    response = make_app(LOGO_PATH=str(tmp_path / name)).test_client().get("/branding/logo")
    assert response.status_code == 404
