# SPDX-License-Identifier: GPL-3.0-or-later
"""An administrator sets the mail server from the settings page, then removes it."""

from __future__ import annotations

from flask import Flask
from playwright.sync_api import Page, expect
from sqlalchemy import update

from aineca.db import get_session
from aineca.models.auth import User
from tests.browser import BrowserErrors
from tests.smtp import mail_server, run_jobs


def test_set_the_mail_server(
    page: Page, live_app: Flask, live_server: str, browser_errors: BrowserErrors
) -> None:
    with live_app.app_context():
        session = get_session()
        query = update(User).where(User.username == "browser")
        session.execute(query.values(email="browser@example.org"))
        session.commit()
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
        page.get_by_role("button", name="Send a test message").click()
        page.wait_for_url("**done=test")
        run_jobs(live_app)
        page.goto(f"{live_server}/admin/settings")
        expect(page.get_by_text("accepted by the server")).to_be_visible()
        assert mailbox.last()[0] == "browser@example.org"
        page.get_by_role("button", name="Stop sending e-mail").click()
        page.wait_for_url("**done=saved")
        expect(page.get_by_label("Server")).to_have_value("")
        expect(page.get_by_role("button", name="Send a test message")).to_have_count(0)
    assert not browser_errors.messages
