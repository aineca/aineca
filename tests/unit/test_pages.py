# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import pytest
from flask.testing import FlaskClient

from aineca.auth import public
from tests.conftest import make_app

PAGES = {
    "/": ("Public portal", "Portail public"),
    "/authorities/": ("Certification trees", "Arbres de certification"),
    "/ra/": ("Registration authority", "Autorité d'enregistrement"),
    "/ca/": ("Certification authority", "Autorité de certification"),
    "/admin/": ("Administration", "Administration"),
    "/api/": ("REST API", "API REST"),
    "/protocols/": ("Enrolment protocols", "Protocoles d'inscription"),
}


@pytest.mark.parametrize(("path", "titles"), PAGES.items())
def test_placeholder_pages_in_both_languages(
    admin_client: FlaskClient, path: str, titles: tuple[str, str]
) -> None:
    client = admin_client
    for lang, title in zip(("en", "fr"), titles, strict=True):
        response = client.get(f"{path}?lang={lang}")
        assert response.status_code == 200
        html = response.get_data(as_text=True)
        assert f"<h1>{title}</h1>" in html
        assert f'<html lang="{lang}">' in html


def test_navigation_marks_current_page(admin_client: FlaskClient) -> None:
    html = admin_client.get("/ca/").get_data(as_text=True)
    assert 'href="/ca/" aria-current="page"' in html
    # A page under a section marks the section.
    html = admin_client.get("/admin/audit/").get_data(as_text=True)
    assert 'href="/admin/" aria-current="true"' in html


@pytest.mark.parametrize(
    ("path", "target"),
    [("/", "/help/portal"), ("/ra/", "/help/ra"), ("/admin/", "/help/admin"), ("/help/", "/help/")],
)
def test_header_help_link_targets_section(
    admin_client: FlaskClient, path: str, target: str
) -> None:
    html = admin_client.get(path).get_data(as_text=True)
    assert f'class="header-link" href="{target}"' in html


def test_not_found_page_is_translated(client: FlaskClient) -> None:
    response = client.get("/missing?lang=fr")
    assert response.status_code == 404
    assert "Cette page n'existe pas." in response.get_data(as_text=True)


def test_server_error_page() -> None:
    from tests.conftest import make_app

    app = make_app()
    app.config["PROPAGATE_EXCEPTIONS"] = False

    @app.get("/_boom")
    @public
    def boom() -> str:
        raise RuntimeError

    response = app.test_client().get("/_boom")
    assert response.status_code == 500
    assert "Something went wrong" in response.get_data(as_text=True)


@pytest.mark.parametrize("path", ["/", "/api/", "/help/", "/no-such-page"])
def test_demo_mode_banner_on_every_page(path: str) -> None:
    client = make_app(DEMO_MODE=True).test_client()
    html = client.get(path).get_data(as_text=True)
    assert '<p class="demo-banner"><strong>Demo mode.</strong>' in html
    french = client.get(f"{path}?lang=fr").get_data(as_text=True)
    assert "<strong>Mode démo.</strong>" in french


def test_no_banner_outside_demo_mode(client: FlaskClient) -> None:
    assert "demo-banner" not in client.get("/").get_data(as_text=True)
