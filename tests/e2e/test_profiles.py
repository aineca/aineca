# SPDX-License-Identifier: GPL-3.0-or-later
"""From a ceremony's certificates to a profile, in a real browser."""

from __future__ import annotations

import uuid

from cryptography.hazmat.primitives import hashes
from playwright.sync_api import Page, expect

from aineca.profiles import ca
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
    # Widening the exception waits for a second CA administrator (ADR 0040).
    expect(page.locator("main")).to_contain_text("A second CA administrator approves it")
    expect(page.locator("main")).to_contain_text("What changes from version 1")
    expect(page.get_by_role("button", name="Withdraw my proposal")).to_be_visible()
    expect(page.locator(".badge--danger")).to_have_count(0)


def test_ca_profile_file(page: Page, live_server: str, browser_errors: BrowserErrors) -> None:
    """From the form to the file and the options given to a ceremony."""
    name = f"intermediate-{uuid.uuid4().hex[:8]}"
    page.goto(f"{live_server}/ca/?lang=en")
    page.get_by_role("link", name="CA profiles").click()
    page.get_by_role("link", name="Create a subordinate CA profile").click()
    page.get_by_label("Name", exact=True).fill(name)
    page.get_by_label("Levels of CAs allowed below").select_option("1")
    page.get_by_label("Revocation list (CRL) of the CA that signs").fill(
        "http://pki.example.org/root.crl"
    )
    page.get_by_role("button", name="Create the profile").click()
    expect(page.locator("main")).to_contain_text("Profile created.")
    with page.expect_download() as waiting:
        page.get_by_role("link", name=f"Download {name}-v1.json").click()
    data = waiting.value.path().read_bytes()
    file = ca.read_file(data, page.locator("code.hash").inner_text())
    assert (file.name, file.version, file.spec.path_length) == (name, 1, 1)
    expect(page.locator("pre")).to_contain_text(f"--profile-sha256 {file.sha256}")


def test_renewed_ca(page: Page, live_server: str, browser_errors: BrowserErrors) -> None:
    tag = uuid.uuid4().hex[:8]
    root = make_ca(f"Root {tag}")
    _import(page, live_server, f"root-{tag}", root)
    newer = make_ca(f"Root {tag}", key=root.key, days=900, age=0)
    page.get_by_role("link", name="Update the certificate").click()
    page.get_by_label("Or paste the certificate").fill(newer.pem.decode())
    page.get_by_label("Fingerprint in the ceremony record").fill(
        newer.certificate.fingerprint(hashes.SHA256()).hex()
    )
    page.get_by_role("button", name="Update the certificate").click()
    expect(page.locator("main")).to_contain_text("Certificate updated.")
    expect(page.locator("main")).to_contain_text(
        newer.certificate.fingerprint(hashes.SHA256()).hex()
    )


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
