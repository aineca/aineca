# SPDX-License-Identifier: GPL-3.0-or-later
"""From a ceremony's certificates to a profile, in a real browser."""

from __future__ import annotations

import uuid

from cryptography.hazmat.primitives import hashes
from playwright.sync_api import Page, expect

from tests.browser import BrowserErrors
from tests.pki import TestCA, make_ca


def _import(page: Page, server: str, name: str, ca: TestCA) -> None:
    page.goto(f"{server}/ca/import?lang=en")
    page.get_by_label("Name", exact=True).fill(name)
    page.get_by_label("Certificate file").set_input_files(
        files=[{"name": "ca.pem", "mimeType": "application/x-pem-file", "buffer": ca.pem}]
    )
    page.get_by_label("Fingerprint in the ceremony record").fill(
        ca.certificate.fingerprint(hashes.SHA256()).hex()
    )
    page.get_by_role("button", name="Import").click()
    expect(page.locator("main")).to_contain_text("CA imported")


def test_import_then_profile(page: Page, live_server: str, browser_errors: BrowserErrors) -> None:
    tag = uuid.uuid4().hex[:8]
    root = make_ca(f"Root {tag}")
    _import(page, live_server, f"root-{tag}", root)
    _import(page, live_server, f"issuing-{tag}", make_ca(f"Issuing {tag}", root, path_length=0))

    page.get_by_role("link", name="Certificate profiles").click()
    page.get_by_role("link", name="Create a profile").click()
    page.get_by_role("link", name="TLS server").click()
    page.get_by_label("Name", exact=True).fill(f"web-{tag}")
    page.get_by_label("Classical hierarchy").select_option(f"issuing-{tag}")
    page.get_by_label("Domains").fill("example.org\nexample.net")
    page.get_by_role("button", name="Create the profile").click()
    expect(page.locator("main")).to_contain_text("Profile created.")
    expect(page.locator("main")).to_contain_text("example.net, example.org")
    expect(page.locator(".badge--danger")).to_have_count(0)

    page.get_by_role("link", name="Change").click()
    page.get_by_label("RSA 2048").check()
    page.get_by_label("Reason").fill("Printers that only make RSA 2048 keys, until 2028")
    page.get_by_role("button", name="Save as a new version").click()
    expect(page.locator("main")).to_contain_text("Saved as version 2.")
    expect(page.locator(".badge--danger")).to_have_text("below the crypto floor")
    page.get_by_role("link", name="version 1").click()
    expect(page.locator("main")).to_contain_text("This is an earlier version.")


def test_errors_lead_to_their_fields(page: Page, live_server: str) -> None:
    # The refusal comes with status 400, which the browser logs as an error.
    page.goto(f"{live_server}/ca/profiles/new?template=tls-server&lang=en")
    page.get_by_label("Name", exact=True).fill("Bad Name")
    page.get_by_label("RSA 2048").check()
    page.get_by_role("button", name="Create the profile").click()
    summary = page.get_by_role("alert")
    expect(summary).to_contain_text("Nothing was saved.")
    summary.get_by_role("link", name="Say why keys below").click()
    expect(page.get_by_label("Reason")).to_be_focused()
