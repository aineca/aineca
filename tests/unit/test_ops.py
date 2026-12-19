# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from flask.testing import FlaskClient

from aineca.security import SVG_POLICY
from tests.conftest import make_app

STATIC_IMG = Path(__file__).resolve().parents[2] / "src" / "aineca" / "static" / "img"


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


def test_metrics_only_under_their_plain_path(client: FlaskClient) -> None:
    for written in ("/%6detrics", "/%6D%65trics", "/metric%73"):
        assert client.get(written).status_code == 404, written
    assert client.get("/metrics").status_code == 200


def test_metrics_measure_how_long_requests_take(
    client: FlaskClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aineca import metrics

    def total() -> float:
        return sum(
            s.value
            for m in metrics.LATENCY.collect()
            for s in m.samples
            if s.name.endswith("_sum") and s.labels["endpoint"] == "ops.healthz"
        )

    before = total()
    clock = iter((100.0, 102.5))
    with monkeypatch.context() as patch:
        # The module's clock only, not the process's.
        patch.setattr(metrics, "time", SimpleNamespace(perf_counter=lambda: next(clock)))
        client.get("/healthz")
    assert total() - before == pytest.approx(2.5)


def test_invented_methods_make_no_new_series(client: FlaskClient) -> None:
    from aineca.metrics import REQUESTS

    for n in range(5):
        client.open("/", method=f"X{n}INVENTED")
    methods = {s.labels["method"] for m in REQUESTS.collect() for s in m.samples}
    assert not any(m.endswith("INVENTED") for m in methods)
    assert "other" in methods


def test_metrics_multiprocess_mode(
    client: FlaskClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The page adds up what the other processes counted, as under gunicorn."""
    monkeypatch.setenv("PROMETHEUS_MULTIPROC_DIR", str(tmp_path))
    count = (
        "from aineca import metrics\n"
        "metrics.REQUESTS.labels(method='GET', endpoint='elsewhere', status='200').inc()\n"
    )
    for _ in range(2):  # two worker processes
        subprocess.run([sys.executable, "-c", count], check=True, env=os.environ.copy())
    response = client.get("/metrics")
    assert response.status_code == 200
    assert (
        b'aineca_http_requests_total{endpoint="elsewhere",method="GET",status="200"} 2.0'
        in response.data
    )


@pytest.mark.parametrize(
    ("url", "builtin"),
    [("/branding/logo", "aineca-logo.svg"), ("/branding/logo-dark", "aineca-logo-dark.svg")],
)
def test_builtin_logos_are_sandboxed(client: FlaskClient, url: str, builtin: str) -> None:
    response = client.get(url)
    assert response.status_code == 200
    assert response.mimetype == "image/svg+xml"
    assert response.headers["Content-Security-Policy"] == SVG_POLICY
    assert response.data == (STATIC_IMG / builtin).read_bytes()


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
    assert response.headers["Content-Security-Policy"] == SVG_POLICY


def test_configured_dark_logo(tmp_path: Path) -> None:
    light, dark = tmp_path / "light.png", tmp_path / "dark.png"
    light.write_bytes(b"\x89PNG light")
    dark.write_bytes(b"\x89PNG dark")
    client = make_app(LOGO_PATH=str(light), LOGO_DARK_PATH=str(dark)).test_client()
    assert client.get("/branding/logo").data == b"\x89PNG light"
    assert client.get("/branding/logo-dark").data == b"\x89PNG dark"


def test_custom_light_logo_serves_both_themes(tmp_path: Path) -> None:
    light = tmp_path / "light.png"
    light.write_bytes(b"\x89PNG light")
    client = make_app(LOGO_PATH=str(light)).test_client()
    assert client.get("/branding/logo-dark").data == b"\x89PNG light"


@pytest.mark.parametrize("name", ["logo.gif", "missing.png"])
@pytest.mark.parametrize(
    ("setting", "url"), [("LOGO_PATH", "/branding/logo"), ("LOGO_DARK_PATH", "/branding/logo-dark")]
)
def test_unusable_logo_is_not_served(tmp_path: Path, name: str, setting: str, url: str) -> None:
    if name.endswith(".gif"):
        (tmp_path / name).write_bytes(b"GIF89a")
    response = make_app(**{setting: str(tmp_path / name)}).test_client().get(url)
    assert response.status_code == 404


def test_favicon_at_root(client: FlaskClient) -> None:
    response = client.get("/favicon.ico")
    assert response.status_code == 200
    assert response.data == (STATIC_IMG / "favicon.ico").read_bytes()


def test_static_svg_is_sandboxed(client: FlaskClient) -> None:
    response = client.get("/static/img/favicon.svg")
    assert response.status_code == 200
    assert response.headers["Content-Security-Policy"] == SVG_POLICY


def test_pages_link_logos_and_icons(client: FlaskClient) -> None:
    page = client.get("/").get_data(as_text=True)
    assert 'src="/branding/logo"' in page
    assert 'src="/branding/logo-dark"' in page
    assert '<link rel="icon" href="/favicon.ico" sizes="32x32">' in page
    assert 'href="/static/img/favicon.svg" type="image/svg+xml"' in page
    assert '<link rel="apple-touch-icon" href="/static/img/apple-touch-icon.png">' in page
    for name in ("favicon.svg", "apple-touch-icon.png"):
        assert client.get(f"/static/img/{name}").status_code == 200
