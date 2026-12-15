# SPDX-License-Identifier: GPL-3.0-or-later
"""axe-core accessibility checks against WCAG 2.2 AA, in both themes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from flask import Flask
from playwright.sync_api import Browser, Page

from tests.browser import PLACEHOLDER_PAGES

AXE = Path(__file__).parent / "vendor" / "axe.min.js"
WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]
PAGES = [
    *PLACEHOLDER_PAGES,
    "/help/ca",
    "/help/admin",
    "/admin/demo-job",
    "/admin/audit/checkpoints",
    "/admin/audit/import",
    "/admin/users/",
    "/admin/users/new",
    "/admin/users/browser",
    "/account/",
    "/account/totp",
    "/does-not-exist",
]


def _violations(page: Page) -> list[dict[str, Any]]:
    page.add_script_tag(path=str(AXE))
    result: dict[str, Any] = page.evaluate(
        "tags => axe.run(document, {runOnly: {type: 'tag', values: tags}})", WCAG_TAGS
    )
    return list(result["violations"])


def _describe(violations: list[dict[str, Any]]) -> str:
    lines = []
    for violation in violations:
        lines.append(f"{violation['id']} ({violation['impact']}): {violation['help']}")
        lines.extend(
            f"    {node['target']}: {node['failureSummary']}" for node in violation["nodes"]
        )
    return "\n".join(lines)


@pytest.fixture(params=["light", "dark"])
def themed_page(
    request: pytest.FixtureRequest, browser: Browser, signed_in_state: dict[str, Any]
) -> Any:
    # axe is injected as a script, which the application's CSP rightly forbids.
    context = browser.new_context(
        color_scheme=request.param, bypass_csp=True, storage_state=signed_in_state
    )
    yield context.new_page()
    context.close()


@pytest.fixture(params=["light", "dark"])
def anonymous_page(request: pytest.FixtureRequest, browser: Browser) -> Any:
    context = browser.new_context(color_scheme=request.param, bypass_csp=True)
    yield context.new_page()
    context.close()


@pytest.mark.parametrize("lang", ["en", "fr"])
@pytest.mark.parametrize("path", PAGES)
def test_no_wcag_violations(themed_page: Page, live_server: str, path: str, lang: str) -> None:
    themed_page.goto(f"{live_server}{path}?lang={lang}")
    violations = _violations(themed_page)
    assert not violations, _describe(violations)


@pytest.mark.parametrize("target", ["light", "dark"])
def test_explicit_theme_choice(browser: Browser, live_server: str, target: str) -> None:
    """The toggle's explicit choice, against the opposite system setting."""
    system = "dark" if target == "light" else "light"
    context = browser.new_context(color_scheme=system, bypass_csp=True)
    page = context.new_page()
    page.goto(f"{live_server}/")
    page.locator("#theme-toggle").click()
    assert page.get_attribute("html", "data-theme") == target
    violations = _violations(page)
    context.close()
    assert not violations, _describe(violations)


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_audit_log_pages(themed_page: Page, live_server: str, lang: str) -> None:
    """The audit log with entries, a verification report and an entry page."""
    themed_page.goto(f"{live_server}/admin/audit/?lang={lang}")
    themed_page.locator("form[action$='/verify'] button").click()
    themed_page.locator("#audit-result .report").wait_for()
    violations = _violations(themed_page)
    assert not violations, _describe(violations)
    themed_page.goto(f"{live_server}/admin/audit/?lang={lang}")
    violations = _violations(themed_page)
    assert not violations, _describe(violations)
    themed_page.locator("#audit-entries tbody a").first.click()
    themed_page.wait_for_url("**/admin/audit/entries/*")
    violations = _violations(themed_page)
    assert not violations, _describe(violations)
    themed_page.set_viewport_size({"width": 320, "height": 640})
    violations = _violations(themed_page)
    assert not violations, _describe(violations)


def _check(page: Page) -> None:
    violations = _violations(page)
    assert not violations, _describe(violations)


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_sign_in_and_setup_pages(
    anonymous_page: Page, live_app: Flask, live_server: str, lang: str
) -> None:
    """The pages before a session exists: sign-in, both setup steps."""
    from aineca.auth import accounts
    from aineca.db import get_session

    anonymous_page.goto(f"{live_server}/login?lang={lang}")
    _check(anonymous_page)
    anonymous_page.fill("#username", "nobody")
    anonymous_page.fill("#password", "wrong password, surely")
    anonymous_page.locator("form[action='/login'] button").click()
    anonymous_page.locator(".report--error").wait_for()
    _check(anonymous_page)
    with live_app.app_context():
        _user, secret = accounts.create(
            get_session(), actor="a11y", username=f"setup-{lang}-{id(anonymous_page)}", roles=[]
        )
        get_session().commit()
    anonymous_page.goto(f"{live_server}/setup/{secret}?lang={lang}")
    _check(anonymous_page)
    anonymous_page.fill("#password", "correct horse battery staple")
    anonymous_page.fill("#confirm", "correct horse battery staple")
    anonymous_page.locator("form button[type=submit]").click()
    anonymous_page.wait_for_url("**/factor")
    _check(anonymous_page)
