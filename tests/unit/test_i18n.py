# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from flask.testing import FlaskClient

from aineca.i18n import LANG_COOKIE


def test_english_by_default(client: FlaskClient) -> None:
    html = client.get("/protocols/").get_data(as_text=True)
    assert '<html lang="en">' in html
    assert "<h1>Enrolment protocols</h1>" in html


def test_query_parameter_selects_french_and_sets_cookie(client: FlaskClient) -> None:
    response = client.get("/protocols/?lang=fr")
    html = response.get_data(as_text=True)
    assert '<html lang="fr">' in html
    assert "<h1>Protocoles d'inscription</h1>" in html
    cookie = response.headers["Set-Cookie"]
    assert cookie.startswith(f"{LANG_COOKIE}=fr")
    assert "Secure" in cookie
    assert "HttpOnly" in cookie
    # The cookie keeps French on the next page.
    assert '<html lang="fr">' in client.get("/api/").get_data(as_text=True)


def test_accept_language(client: FlaskClient) -> None:
    html = client.get("/", headers={"Accept-Language": "fr-FR,fr;q=0.9"}).get_data(as_text=True)
    assert '<html lang="fr">' in html


def test_unknown_language_is_ignored(client: FlaskClient) -> None:
    response = client.get("/?lang=xx")
    assert '<html lang="en">' in response.get_data(as_text=True)
    assert "Set-Cookie" not in response.headers


def test_language_switcher_marks_current(client: FlaskClient) -> None:
    html = client.get("/api/?lang=fr").get_data(as_text=True)
    assert 'aria-current="true">Français' in html
    assert 'href="/api/?lang=en"' in html
