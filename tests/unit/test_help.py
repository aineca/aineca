# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import itertools
import re
from pathlib import Path

import pytest
from flask.testing import FlaskClient

from aineca.blueprints.helpdocs import SECTION_FOR_BLUEPRINT
from aineca.paths import data_dir
from tests.conftest import make_app

DOCS = data_dir("docs/user")


@pytest.mark.parametrize("page", ["index", *SECTION_FOR_BLUEPRINT.values()])
def test_every_help_page_exists_in_both_languages(page: str) -> None:
    for lang in ("en", "fr"):
        assert (DOCS / lang / f"{page}.md").is_file(), f"docs/user/{lang}/{page}.md"


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_help_headings_skip_no_level(client: FlaskClient, lang: str) -> None:
    """Screen reader users move by heading level: each one is under its parent."""
    for page in sorted({"", *SECTION_FOR_BLUEPRINT.values()}):
        html = client.get(f"/help/{page}?lang={lang}").get_data(as_text=True)
        levels = [int(level) for level in re.findall(r"<h([1-6])\b", html.split('id="main"', 1)[1])]
        for before, after in itertools.pairwise(levels):
            assert after <= before + 1, f"{lang}/{page}: h{after} after h{before}"


def test_help_index_in_english_and_french(client: FlaskClient) -> None:
    assert "<h1>AINECA help</h1>" in client.get("/help/?lang=en").get_data(as_text=True)
    assert "<h1>Aide d'AINECA</h1>" in client.get("/help/?lang=fr").get_data(as_text=True)


def test_help_section(client: FlaskClient) -> None:
    html = client.get("/help/ca").get_data(as_text=True)
    assert "<h1>Certification authority</h1>" in html
    assert 'href="/help/"' in html


@pytest.mark.parametrize("page", ["..%2f..%2fetc%2fpasswd", "UPPER", "-x", "missing"])
def test_bad_or_missing_pages_are_not_found(client: FlaskClient, page: str) -> None:
    assert client.get(f"/help/{page}").status_code == 404


def test_falls_back_to_english(tmp_path: Path) -> None:
    (tmp_path / "en").mkdir()
    (tmp_path / "en" / "only-en.md").write_text("# English only\n")
    client = make_app(HELP_DOCS_DIR=str(tmp_path)).test_client()
    assert "English only" in client.get("/help/only-en?lang=fr").get_data(as_text=True)


HELP_PAGES = sorted({path.stem for lang in ("en", "fr") for path in (DOCS / lang).glob("*.md")})
INDEX_LINK = {"en": "All help topics", "fr": "Toutes les rubriques d'aide"}


@pytest.mark.parametrize("lang", ["en", "fr"])
@pytest.mark.parametrize("page", HELP_PAGES)
def test_one_link_back_to_the_index(client: FlaskClient, page: str, lang: str) -> None:
    """The template adds the link; a page's own Markdown must not repeat it."""
    url = "/help/" if page == "index" else f"/help/{page}"
    html = client.get(f"{url}?lang={lang}").get_data(as_text=True)
    expected = 0 if page == "index" else 1
    assert html.count(f'<a href="/help/">{INDEX_LINK[lang]}</a>') == expected
    assert html.count(">All help topics<") + html.count(">Toutes les rubriques d") == expected
