# SPDX-License-Identifier: GPL-3.0-or-later
"""Setting up an account and signing in, in a real browser.

WebAuthn runs against Chromium's virtual authenticator, so the page script,
the browser API and the server meet for real.
"""

from __future__ import annotations

import base64
import re
import uuid
from collections.abc import Iterator

import pytest
from flask import Flask
from playwright.sync_api import Browser, BrowserContext, Page, expect

from aineca.auth import accounts, totp
from aineca.db import get_session
from tests.browser import BrowserErrors

PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "another horse battery staple"


def _new_account(app: Flask, roles: tuple[str, ...] = ("ra",)) -> tuple[str, str]:
    username = f"e2e-{uuid.uuid4().hex[:8]}"
    with app.app_context():
        _user, secret = accounts.create(
            get_session(), actor="e2e", username=username, roles=roles, display_name="E2E"
        )
        get_session().commit()
    return username, secret


@pytest.fixture
def anonymous(browser: Browser) -> Iterator[BrowserContext]:
    context = browser.new_context()
    yield context
    context.close()


def _errors(page: Page) -> BrowserErrors:
    errors = BrowserErrors()
    page.on("console", errors.on_console)
    page.on("pageerror", errors.on_page_error)
    return errors


def _plug_in_a_key(context: BrowserContext, page: Page) -> None:
    """Give the page Chromium's virtual security key."""
    cdp = context.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    cdp.send(
        "WebAuthn.addVirtualAuthenticator",
        {
            "options": {
                "protocol": "ctap2",
                "transport": "usb",
                "hasResidentKey": False,
                "hasUserVerification": True,
                "isUserVerified": True,
            }
        },
    )


def _choose_password(page: Page) -> None:
    page.get_by_label("New password", exact=True).fill(PASSWORD)
    page.get_by_label("New password again").fill(PASSWORD)
    page.get_by_role("button", name="Continue", exact=True).click()


def test_setup_with_an_authenticator_app_then_sign_in(
    anonymous: BrowserContext, live_app: Flask, live_server: str
) -> None:
    username, secret = _new_account(live_app)
    page = anonymous.new_page()
    errors = _errors(page)
    page.goto(f"{live_server}/setup/{secret}?lang=en")
    _choose_password(page)
    expect(
        page.get_by_role("img", name="QR code for your authenticator application")
    ).to_be_visible()
    seed_text = page.locator("code.hash").inner_text().replace(" ", "")
    seed = base64.b32decode(seed_text + "=" * (-len(seed_text) % 8))
    page.get_by_label("Six-digit code").fill(totp.code_at(seed, totp.current_step()))
    page.get_by_role("button", name="Confirm").click()
    expect(page.get_by_role("heading", level=1)).to_have_text("My account")
    # The registration officer sees the registration page, not the administration.
    nav = page.get_by_role("navigation", name="Main")
    expect(nav.get_by_role("link", name="Registration")).to_be_visible()
    expect(nav.get_by_role("link", name="Administration")).to_have_count(0)

    page.get_by_role("button", name="Sign out", exact=True).click()
    page.goto(f"{live_server}/ra/")
    expect(page).to_have_url(re.compile(r"/login\?next=/ra/"))
    page.get_by_label("User name").fill(username)
    page.get_by_label("Password").fill(PASSWORD)
    page.get_by_role("button", name="Continue", exact=True).click()
    page.get_by_label("Six-digit code").fill(totp.code_at(seed, totp.current_step() + 1))
    page.get_by_role("button", name="Sign in", exact=True).click()
    expect(page.get_by_role("heading", level=1)).to_have_text("Registration authority")
    assert not errors.messages, errors.messages


def test_setup_and_sign_in_with_a_security_key(
    anonymous: BrowserContext, live_app: Flask, live_server: str
) -> None:
    # WebAuthn needs a host name: use localhost, the PUBLIC_URL of the live server.
    origin = live_app.config["PUBLIC_URL"]
    username, secret = _new_account(live_app, ("auditor",))
    page = anonymous.new_page()
    errors = _errors(page)
    _plug_in_a_key(anonymous, page)
    page.goto(f"{origin}/setup/{secret}?lang=en")
    _choose_password(page)
    page.get_by_label("Name of this key, to recognise it later").fill("Virtual key")
    page.get_by_role("button", name="Add my security key").click()
    expect(page.get_by_role("heading", level=1)).to_have_text("My account")
    expect(page.get_by_text("Security key: Virtual key")).to_be_visible()

    page.get_by_role("button", name="Sign out", exact=True).click()
    page.goto(f"{origin}/login?lang=en")
    page.get_by_label("User name").fill(username)
    page.get_by_label("Password").fill(PASSWORD)
    page.get_by_role("button", name="Continue", exact=True).click()
    page.get_by_role("button", name="Use my security key").click()
    expect(page.get_by_role("heading", level=1)).to_have_text("My account")
    assert not errors.messages, errors.messages


def test_change_the_password_and_the_factors(anonymous: BrowserContext, live_app: Flask) -> None:
    """From the account page: a key instead of the app, and a new password."""
    origin = live_app.config["PUBLIC_URL"]
    username, secret = _new_account(live_app, ("auditor",))
    page = anonymous.new_page()
    errors = _errors(page)
    _plug_in_a_key(anonymous, page)
    page.goto(f"{origin}/setup/{secret}?lang=en")
    _choose_password(page)
    shown = page.locator("code.hash").first.inner_text().replace(" ", "")
    seed = base64.b32decode(shown + "=" * (-len(shown) % 8))
    page.get_by_label("Six-digit code").fill(totp.code_at(seed, totp.current_step()))
    page.get_by_label("Six-digit code").press("Enter")
    expect(page.get_by_role("heading", level=1)).to_have_text("My account")

    page.get_by_label("Name of this key, to recognise it later").fill("Virtual key")
    page.get_by_role("button", name="Add a security key").click()
    expect(page.get_by_text("Security key: Virtual key")).to_be_visible()
    page.get_by_role("button", name="Remove the authenticator application").click()
    expect(page.get_by_role("link", name="Add an authenticator application")).to_be_visible()

    page.get_by_label("Current password").fill(PASSWORD)
    page.get_by_label("New password", exact=True).fill(NEW_PASSWORD)
    page.get_by_label("New password again").fill(NEW_PASSWORD)
    page.get_by_role("button", name="Change the password").click()
    page.get_by_role("button", name="Sign out", exact=True).click()

    page.goto(f"{origin}/login?lang=en")
    page.get_by_label("User name").fill(username)
    page.get_by_label("Password").fill(NEW_PASSWORD)
    page.get_by_role("button", name="Continue", exact=True).click()
    page.get_by_role("button", name="Use my security key").click()
    expect(page.get_by_role("heading", level=1)).to_have_text("My account")
    assert not errors.messages, errors.messages


def test_signed_in_header(page: Page, live_server: str, browser_errors: BrowserErrors) -> None:
    page.goto(f"{live_server}/?lang=fr")
    expect(page.get_by_role("link", name="browser")).to_be_visible()
    expect(page.get_by_role("button", name="Se déconnecter", exact=True)).to_be_visible()
    expect(page.get_by_role("link", name="Se connecter")).to_have_count(0)
