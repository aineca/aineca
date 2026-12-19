# SPDX-License-Identifier: GPL-3.0-or-later
"""Every role's placeholder page in a real browser, in English and French."""

from __future__ import annotations

from typing import Any

import pytest
from playwright.sync_api import Browser, Page, expect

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


def test_the_menu_folds_on_a_phone(
    page: Page, live_server: str, browser_errors: BrowserErrors
) -> None:
    page.set_viewport_size({"width": 320, "height": 640})
    page.goto(f"{live_server}/?lang=en")
    menu = page.get_by_role("navigation", name="Main")
    button = page.get_by_role("button", name="Menu")
    expect(menu).to_be_hidden()
    expect(button).to_have_attribute("aria-expanded", "false")
    title = page.get_by_role("heading", level=1).bounding_box()
    assert title is not None
    assert title["y"] + title["height"] < 400, "the header fills the screen"
    button.click()
    expect(menu).to_be_visible()
    expect(button).to_have_attribute("aria-expanded", "true")
    menu.get_by_role("link", name="Authorities").focus()
    page.keyboard.press("Escape")
    expect(menu).to_be_hidden()
    expect(button).to_be_focused()
    page.set_viewport_size({"width": 1280, "height": 720})
    expect(menu).to_be_visible()
    expect(button).to_be_hidden()


def test_the_menu_works_after_going_back(
    page: Page, live_server: str, browser_errors: BrowserErrors
) -> None:
    page.set_viewport_size({"width": 320, "height": 640})
    page.goto(f"{live_server}/?lang=en")
    # Going back in history, htmx puts a new copy of the body in place.
    page.evaluate(
        "document.body.outerHTML = document.body.outerHTML;"
        "document.dispatchEvent(new Event('htmx:historyRestore'))"
    )
    page.get_by_role("button", name="Menu").click()
    expect(page.get_by_role("navigation", name="Main")).to_be_visible()
    page.get_by_role("button", name="Dark theme").click()
    expect(page.locator("html")).to_have_attribute("data-theme", "dark")


def test_without_scripts_the_menu_stays(
    browser: Browser, live_server: str, signed_in_state: dict[str, Any]
) -> None:
    context = browser.new_context(
        java_script_enabled=False,
        storage_state=signed_in_state,  # type: ignore[arg-type]
        viewport={"width": 320, "height": 640},
    )
    page = context.new_page()
    page.goto(f"{live_server}/?lang=en")
    expect(page.get_by_role("navigation", name="Main")).to_be_visible()
    expect(page.locator("#menu-toggle")).to_be_hidden()
    context.close()


def test_long_names_and_small_boxes_on_a_phone(
    page: Page, live_server: str, browser_errors: BrowserErrors
) -> None:
    page.set_viewport_size({"width": 320, "height": 640})
    page.goto(f"{live_server}/help/admin?lang=en")
    page.locator("h1").evaluate("title => { title.textContent = 'a'.repeat(30) + '.example.org'; }")
    assert page.evaluate("document.documentElement.scrollWidth") <= 320, "the page scrolls sideways"
    page.set_viewport_size({"width": 1280, "height": 720})
    page.goto(f"{live_server}/api/?lang=en")
    name = page.locator("code", has_text="self_approval").first
    lines = name.evaluate("code => code.getClientRects().length")
    assert lines == 1, "a name breaks although the page has room"
    page.set_viewport_size({"width": 320, "height": 640})
    page.goto(f"{live_server}/admin/users/new?lang=en")
    for box in page.locator(".check input").all():
        size = box.bounding_box()
        assert size is not None
        assert (round(size["width"]), round(size["height"])) == (20, 20)
