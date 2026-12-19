# SPDX-License-Identifier: GPL-3.0-or-later
"""The audit log pages in a real browser: verification and filters with htmx."""

from __future__ import annotations

import re

from playwright.sync_api import Page, expect

from tests.browser import BrowserErrors


def test_verify_and_filter(
    page: Page, live_server: str, worker: None, browser_errors: BrowserErrors
) -> None:
    page.goto(f"{live_server}/admin/audit/?lang=en")
    expect(page.get_by_role("heading", level=1)).to_have_text("Audit log")
    url = page.url
    page.get_by_role("button", name="Verify the chain").click()
    # htmx shows the verification, then the report once the job worker is
    # done: the page itself is not reloaded.
    expect(page.locator("#audit-result")).to_contain_text("The audit chain verifies")
    assert page.url == url
    page.get_by_label("Action starts with").fill("audit.verify")
    page.get_by_role("button", name="Filter").click()
    expect(page).to_have_url(re.compile(r"/admin/audit/\?action=audit\.verify&"))
    rows = page.locator("#audit-entries tbody tr")
    expect(rows.first).to_contain_text("audit.verify")
    page.get_by_label("Action starts with").fill("no.such.action")
    page.get_by_role("button", name="Filter").click()
    expect(page.locator("#audit-entries")).to_have_text("No entry matches.")
    page.goto(f"{live_server}/admin/audit/?action=audit.verify&lang=fr")
    page.locator("#audit-entries tbody a").first.click()
    expect(page.get_by_role("heading", level=1)).to_contain_text("Entrée d'audit")
    expect(page.locator("main")).to_contain_text("pas encore signée")


def test_import_refuses_a_broken_log(page: Page, live_server: str) -> None:
    # The refusal comes with status 422, which the browser logs as an error:
    # no browser_errors fixture here.
    page.goto(f"{live_server}/admin/audit/import?lang=en")
    page.get_by_label("Key event log (key-events.jsonl)").set_input_files(
        files=[{"name": "key-events.jsonl", "mimeType": "application/json", "buffer": b"{nope\n"}]
    )
    page.get_by_role("button", name="Import").click()
    expect(page.locator("main")).to_contain_text("Log refused")
