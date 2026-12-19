# SPDX-License-Identifier: GPL-3.0-or-later
"""From an invitation and a request to a certificate, in a real browser."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography import x509
from flask import Flask
from playwright.sync_api import Browser, Page, expect

from tests.browser import BrowserErrors, Registration, two_approvals
from tests.conftest import api_headers
from tests.registration import allow, approve, attach_everywhere, file_request, make_csr, run_signer
from tests.smtp import run_jobs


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
    attach_everywhere(live_app, "api-ra")
    page.goto(f"{live_server}/api/?lang=en")
    page.get_by_label("API token").fill(secret)
    call = page.locator("#post-api-v1-subscribers")
    call.locator("summary").click()
    body = (
        f'{{"username": "try-{live_registration.tag}", '
        f'"profiles": ["{live_registration.profile}"]}}'
    )
    call.get_by_label("Body (JSON)").fill(body)
    call.get_by_role("button", name="Send").click()
    expect(call.get_by_role("status")).to_contain_text("201")
    call.get_by_role("button", name="Send").click()
    expect(call.get_by_role("status")).to_contain_text("409")


def test_two_officers_approve(
    page: Page,
    live_app: Flask,
    live_server: str,
    live_registration: Registration,
) -> None:
    ra = live_registration
    profile = two_approvals(live_app, ra)
    host = f"two-{ra.tag}.example.org"
    number = file_request(live_app, ra.subscriber, make_csr(host, [host]), profile)
    page.goto(f"{live_server}/ra/requests/{number}?lang=en")
    page.get_by_role("button", name="Approve", exact=True).click()
    expect(page.locator("#progress")).to_contain_text("1 of 2 approvals")
    expect(page.get_by_role("button", name="Approve", exact=True)).to_have_count(0)

    # Requests in progress keep their rule; the profile's page refuses one too many.
    page.goto(f"{live_server}/ca/profiles/{profile}?lang=en")
    page.get_by_label(f"otto-{ra.tag}").uncheck()
    # As many as there are officers in all, one of whom is no longer attached.
    approvals = page.get_by_label("Approvals needed for each request")
    approvals.fill(approvals.get_attribute("max") or "")
    page.get_by_role("button", name="Save the approval rule").click()
    expect(page.get_by_role("alert")).to_contain_text("more approvals than it has active officers")
    approvals.fill("1")
    page.get_by_role("button", name="Save the approval rule").click()
    expect(page.locator("main")).to_contain_text("Approval rule saved.")
    approve(live_app, number, f"otto-{ra.tag}")
    run_signer(live_app)
    page.goto(f"{live_server}/ra/requests/{number}?lang=en")
    expect(page.locator("#progress")).to_contain_text("2 of 2 approvals")
    expect(page.get_by_role("link", name="See the certificate")).to_be_visible()
    allow(live_app, ra.subscriber, [ra.profile])


def test_a_write_without_a_body_from_the_reference(
    page: Page, live_app: Flask, live_server: str
) -> None:
    """The form says it sends JSON even when there is no body."""
    secret = api_headers(live_app, "api-audit", ("auditor",))["Authorization"].split()[1]
    page.goto(f"{live_server}/api/?lang=en")
    page.get_by_label("API token").fill(secret)
    call = page.locator("#post-api-v1-audit-verifications")
    call.locator("summary").click()
    call.get_by_role("button", name="Send").click()
    expect(call.get_by_role("status")).to_contain_text("202")
    run_jobs(live_app)  # the verification it queued, not left to the next tests
