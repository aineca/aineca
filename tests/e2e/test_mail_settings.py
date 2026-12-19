# SPDX-License-Identifier: GPL-3.0-or-later
"""An administrator sets the mail server from the settings page, then removes it."""

from __future__ import annotations

from flask import Flask
from playwright.sync_api import Page, expect

from tests.browser import BrowserErrors
from tests.smtp import mail_server, run_jobs, start_worker


def test_set_the_mail_server(
    page: Page, live_app: Flask, live_server: str, browser_errors: BrowserErrors
) -> None:
    start_worker(live_app)
    with mail_server() as mailbox:
        page.goto(f"{live_server}/admin/settings")
        page.get_by_label("Server").fill("localhost")
        page.get_by_label("Encryption").select_option("none")
        page.get_by_label("Port").fill(str(mailbox.port))
        page.get_by_label("Sender").fill("AINECA <pki@example.org>")
        mail = page.locator("section", has=page.get_by_role("heading", name="Outgoing e-mail"))
        mail.get_by_role("button", name="Save").click()
        expect(page.get_by_role("status")).to_have_text("Saved.")
        expect(page.get_by_label("Server")).to_have_value("localhost")
        page.get_by_label("Send to").fill("browser@example.org")
        page.get_by_role("button", name="Send a test message").click()
        trial = page.locator("#mail-trial")
        expect(trial).to_contain_text("Sending a test message to browser@example.org")
        run_jobs(live_app)
        # The page finds out by itself.
        expect(trial).to_contain_text("The server accepted the test message")
        assert mailbox.last()[0] == "browser@example.org"
        page.get_by_role("button", name="Stop sending e-mail").click()
        expect(page.locator(".status-message")).to_have_text("Saved.")
        expect(page.get_by_label("Server")).to_have_value("")
        expect(page.get_by_role("button", name="Send a test message")).to_have_count(0)
    assert not browser_errors.messages
