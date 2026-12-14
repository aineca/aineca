# SPDX-License-Identifier: GPL-3.0-or-later
"""Every role's placeholder page in a real browser, in English and French."""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, expect

from tests.browser import PLACEHOLDER_PAGES, BrowserErrors


@pytest.mark.parametrize(("path", "titles"), PLACEHOLDER_PAGES.items())
def test_page_in_both_languages(
    page: Page,
    live_server: str,
    browser_errors: BrowserErrors,
    path: str,
    titles: tuple[str, str],
) -> None:
    page.goto(f"{live_server}{path}?lang=en")
    expect(page.locator("html")).to_have_attribute("lang", "en")
    expect(page.get_by_role("heading", level=1)).to_have_text(titles[0])
    page.get_by_role("link", name="Français").click()
    expect(page.locator("html")).to_have_attribute("lang", "fr")
    expect(page.get_by_role("heading", level=1)).to_have_text(titles[1])


def test_language_choice_is_remembered(page: Page, live_server: str) -> None:
    page.goto(f"{live_server}/ra/?lang=fr")
    page.get_by_role("navigation", name="Principal").get_by_role(
        "link", name="Certification"
    ).click()
    expect(page.get_by_role("heading", level=1)).to_have_text("Autorité de certification")


def test_help_link_opens_the_section(
    page: Page, live_server: str, browser_errors: BrowserErrors
) -> None:
    page.goto(f"{live_server}/ra/?lang=fr")
    page.get_by_role("link", name="Aide", exact=True).click()
    expect(page).to_have_url(f"{live_server}/help/ra")
    expect(page.get_by_role("heading", level=1)).to_have_text("Autorité d'enregistrement")


def test_skip_link_moves_focus_to_main(page: Page, live_server: str) -> None:
    page.goto(f"{live_server}/")
    page.keyboard.press("Tab")
    skip = page.get_by_role("link", name="Skip to main content")
    expect(skip).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.locator("#main")).to_be_focused()
