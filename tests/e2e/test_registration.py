# SPDX-License-Identifier: GPL-3.0-or-later
"""From an invitation and a request to a certificate, in a real browser."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography import x509
from flask import Flask
from playwright.sync_api import Browser, Page, expect

from tests.browser import BrowserErrors, Registration
from tests.conftest import api_headers
from tests.registration import make_csr, run_signer


@pytest.fixture
def subscriber(browser: Browser, live_registration: Registration) -> Iterator[Page]:
    context = browser.new_context(storage_state=live_registration.subscriber_state)
    yield context.new_page()
    context.close()


def test_request_approve_download(  # noqa: PLR0917
    page: Page,
    subscriber: Page,
    live_app: Flask,
    live_server: str,
    live_registration: Registration,
    browser_errors: BrowserErrors,
) -> None:
    host = f"www-{live_registration.tag}.example.org"
    subscriber.goto(f"{live_server}/?lang=en")
    subscriber.get_by_role("main").get_by_role("link", name="My certificates").click()
    subscriber.get_by_role("link", name="Request a certificate").click()
    subscriber.get_by_label("Request file").set_input_files(
        files=[
            {"name": "www.csr", "mimeType": "application/pkcs10", "buffer": make_csr(host, [host])}
        ]
    )
    subscriber.get_by_label("DNS names").fill(f"api.{host}")
    subscriber.get_by_label("Comment for the registration officer").fill("New site")
    subscriber.get_by_role("button", name="File the request").click()
    expect(subscriber.locator("main")).to_contain_text("Request filed.")

    page.goto(f"{live_server}/ra/?lang=en")
    page.get_by_role("row").filter(has_text=host).get_by_role("link").click()
    expect(page.locator("main")).to_contain_text(f"{host}, api.{host}")
    page.get_by_role("button", name="Approve and issue").click()
    expect(page.locator("#progress")).to_contain_text("approved, being signed")

    # Both pages follow the signer by themselves.
    run_signer(live_app)
    expect(page.get_by_role("link", name="See the certificate")).to_be_visible(timeout=10_000)
    subscriber.reload()
    subscriber.get_by_role("link", name="See the certificate").click()
    with subscriber.expect_download() as download:
        subscriber.get_by_role("link", name="Download the certificate and its chain").click()
    chain = x509.load_pem_x509_certificates(Path(download.value.path()).read_bytes())
    assert len(chain) == 2
    chain[0].verify_directly_issued_by(chain[1])

    page.get_by_role("link", name="See the certificate").click()
    page.get_by_label("Reason").select_option("superseded")
    page.get_by_role("button", name="Revoke the certificate").click()
    expect(page.locator(".danger")).to_contain_text("This certificate is revoked")


def test_invite_a_subscriber(
    page: Page, live_server: str, live_registration: Registration, browser_errors: BrowserErrors
) -> None:
    page.goto(f"{live_server}/ra/subscribers/new?lang=en")
    page.get_by_label("User name").fill(f"nina-{live_registration.tag}")
    page.get_by_label(f"Web {live_registration.tag}").check()
    page.get_by_role("button", name="Create the account").click()
    expect(page.locator("main")).to_contain_text(f"{live_server}/setup/")
    page.get_by_role("link", name="Back to the subscriber").click()
    expect(page.get_by_label(f"Web {live_registration.tag}")).to_be_checked()


def test_try_a_call_from_the_reference(
    page: Page, live_app: Flask, live_server: str, browser_errors: BrowserErrors
) -> None:
    secret = api_headers(live_app, "api-try", ("auditor",))["Authorization"].split()[1]
    page.goto(f"{live_server}/api/?lang=en")
    page.get_by_label("API token").fill(secret)
    call = page.locator("#get-api-v1-me")
    call.locator("summary").click()
    call.get_by_role("button", name="Send").click()
    expect(call.get_by_role("status")).to_contain_text("200")
    expect(call.locator("form pre")).to_contain_text('"username": "api-try"')

    call = page.locator("#get-api-v1-users-username")
    call.locator("summary").click()
    call.get_by_label("username", exact=True).fill("api-try")
    call.get_by_role("button", name="Send").click()
    expect(call.locator("form pre")).to_contain_text('"username": "api-try"')


def test_a_post_from_the_reference(
    page: Page, live_app: Flask, live_server: str, live_registration: Registration
) -> None:
    """The form sends JSON, and the API answers without a form token."""
    secret = api_headers(live_app, "api-ra", ("ra",))["Authorization"].split()[1]
    page.goto(f"{live_server}/api/?lang=en")
    page.get_by_label("API token").fill(secret)
    call = page.locator("#post-api-v1-subscribers")
    call.locator("summary").click()
    body = f'{{"username": "try-{live_registration.tag}"}}'
    call.get_by_label("Body (JSON)").fill(body)
    call.get_by_role("button", name="Send").click()
    expect(call.get_by_role("status")).to_contain_text("201")
    call.get_by_role("button", name="Send").click()
    expect(call.get_by_role("status")).to_contain_text("409")
