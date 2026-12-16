# SPDX-License-Identifier: GPL-3.0-or-later
"""Creating one's own account in a real browser, from the portal to the account page."""

from __future__ import annotations

import base64
import uuid

from flask import Flask
from playwright.sync_api import Browser, expect

from aineca.auth import totp
from tests.browser import Registration, self_registration
from tests.smtp import mail_server, run_jobs


def test_register(
    browser: Browser, live_app: Flask, live_server: str, live_registration: Registration
) -> None:
    name = f"new-{uuid.uuid4().hex[:8]}"
    with mail_server() as mailbox, self_registration(live_app, live_registration, mailbox):
        context = browser.new_context(locale="en-GB")
        page = context.new_page()
        page.goto(live_server)
        page.get_by_role("link", name="Create an account").click()
        expect(page.get_by_text(f"Web {live_registration.tag}")).to_be_visible()
        page.get_by_label("E-mail address").fill(f"{name}@example.org")
        page.get_by_role("button", name="Send me the link").click()
        expect(page.get_by_role("heading", level=1)).to_have_text("Read your messages")
        run_jobs(live_app)
        page.goto(f"{live_server}{mailbox.link()}")
        page.get_by_label("User name").fill(name)
        page.get_by_role("button", name="Create my account").click()
        page.locator("#password").fill("correct horse battery staple")
        page.locator("#confirm").fill("correct horse battery staple")
        page.get_by_role("button", name="Continue").click()
        page.wait_for_url("**/factor")
        seed = base64.b32decode(page.locator("code").first.inner_text().replace(" ", ""))
        page.get_by_label("Six-digit code").fill(totp.code_at(seed, totp.current_step()))
        page.locator("form[action$='/totp'] button").click()
        page.wait_for_url("**/account/")
        expect(page.get_by_text(f"{name}@example.org")).to_be_visible()
        expect(page.get_by_text("confirmed", exact=True)).to_be_visible()
        page.get_by_role("link", name="My certificates").first.click()
        expect(page.get_by_role("link", name="Request a certificate")).to_be_visible()
        context.close()
