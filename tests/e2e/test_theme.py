# SPDX-License-Identifier: GPL-3.0-or-later
"""The light and dark theme toggle."""

from __future__ import annotations

import re

from playwright.sync_api import Browser, Page, expect

from tests.browser import BrowserErrors


def _background(page: Page) -> str:
    # The theme colours the root element; the body is transparent over it.
    return str(page.evaluate("getComputedStyle(document.documentElement).backgroundColor"))


def _expect_logo(page: Page, theme: str) -> None:
    other = "dark" if theme == "light" else "light"
    expect(page.locator(f".brand__logo--{theme}")).to_be_visible()
    expect(page.locator(f".brand__logo--{other}")).to_be_hidden()
    expect(page.get_by_role("link", name="AINECA")).to_be_visible()


def test_toggle_switches_and_remembers(
    page: Page, live_server: str, browser_errors: BrowserErrors
) -> None:
    page.emulate_media(color_scheme="light")
    page.goto(f"{live_server}/")
    toggle = page.locator("#theme-toggle")
    # The label names the action; a plain button, so no pressed state.
    expect(toggle).to_be_visible()
    expect(page.get_by_role("button", name="Dark theme", exact=True)).to_be_visible()
    expect(toggle).not_to_have_attribute("aria-pressed", re.compile(".*"))
    light = _background(page)
    _expect_logo(page, "light")

    toggle.click()
    expect(page.locator("html")).to_have_attribute("data-theme", "dark")
    expect(page.get_by_role("button", name="Light theme", exact=True)).to_be_visible()
    assert _background(page) != light
    _expect_logo(page, "dark")

    page.reload()
    expect(page.locator("html")).to_have_attribute("data-theme", "dark")
    expect(page.get_by_role("button", name="Light theme", exact=True)).to_be_visible()

    page.get_by_role("button", name="Light theme", exact=True).click()
    expect(page.locator("html")).to_have_attribute("data-theme", "light")
    expect(page.get_by_role("button", name="Dark theme", exact=True)).to_be_visible()
    assert _background(page) == light
    _expect_logo(page, "light")


def test_toggle_label_in_french(page: Page, live_server: str) -> None:
    page.emulate_media(color_scheme="dark")
    page.goto(f"{live_server}/?lang=fr")
    expect(page.get_by_role("button", name="Thème clair", exact=True)).to_be_visible()
    page.get_by_role("button", name="Thème clair", exact=True).click()
    expect(page.get_by_role("button", name="Thème sombre", exact=True)).to_be_visible()


def test_follows_system_setting(browser: Browser, live_server: str) -> None:
    context = browser.new_context(color_scheme="dark")
    page = context.new_page()
    errors = BrowserErrors()
    page.on("pageerror", errors.on_page_error)
    page.goto(f"{live_server}/")
    expect(page.locator("html")).not_to_have_attribute("data-theme", "dark")
    expect(page.get_by_role("button", name="Light theme", exact=True)).to_be_visible()
    _expect_logo(page, "dark")
    assert not errors.messages
    context.close()


def test_toggle_hidden_without_javascript(browser: Browser, live_server: str) -> None:
    context = browser.new_context(java_script_enabled=False)
    page = context.new_page()
    page.goto(f"{live_server}/")
    expect(page.locator("#theme-toggle")).to_be_hidden()
    _expect_logo(page, "light")
    context.close()
