# SPDX-License-Identifier: GPL-3.0-or-later
"""A subscriber asks for a revocation, and programs see it."""

from __future__ import annotations

import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import ocsp
from flask import Flask
from playwright.sync_api import Browser, Page, expect

from tests.browser import BrowserErrors, Registration, revocation_status
from tests.registration import approve, certificate_of, file_request, make_csr, run_signer


def _ask(
    page: Page, server: str, certificate: x509.Certificate, issuer: x509.Certificate
) -> ocsp.OCSPResponse:
    """Ask the OCSP responder, as a program does."""
    builder = ocsp.OCSPRequestBuilder().add_certificate(certificate, issuer, hashes.SHA256())
    answer = page.request.post(
        f"{server}/pki/ocsp",
        data=builder.build().public_bytes(Encoding.DER),
        headers={"Content-Type": "application/ocsp-request"},
    )
    assert answer.headers["content-type"] == "application/ocsp-response"
    return ocsp.load_der_ocsp_response(answer.body())


def test_ask_refuse_ask_revoke(  # noqa: PLR0917
    page: Page,
    browser: Browser,
    live_app: Flask,
    live_server: str,
    live_registration: Registration,
    tmp_path: Path,
    browser_errors: BrowserErrors,
) -> None:
    ra = live_registration
    issuer = ra.signer.hierarchies["classical"].issuing
    host = f"leak-{ra.tag}.example.org"
    context = browser.new_context(storage_state=ra.subscriber_state)
    subscriber = context.new_page()
    with revocation_status(live_app, ra, tmp_path / "ocsp") as work:
        work()
        number = file_request(live_app, ra.subscriber, make_csr(host, [host]), ra.profile)
        approve(live_app, number, "browser")
        run_signer(live_app)
        work()
        row = certificate_of(live_app, number)
        certificate = x509.load_der_x509_certificate(row.certificate)
        good = _ask(page, live_server, certificate, issuer)
        assert good.certificate_status is ocsp.OCSPCertStatus.GOOD

        subscriber.goto(f"{live_server}/my/certificates/{row.id}?lang=en")
        subscriber.get_by_label("Reason").select_option("superseded")
        subscriber.get_by_role("button", name="Ask to revoke the certificate").click()
        expect(subscriber.locator("main")).to_contain_text("Request sent.")

        page.goto(f"{live_server}/ra/revocations?lang=en")
        page.get_by_role("row").filter(has_text=host).get_by_role("link").click()
        page.get_by_label("Why the certificate stays valid").fill("The new one is not in place")
        page.get_by_role("button", name="Refuse the revocation").click()
        expect(page.locator("main")).to_contain_text("the certificate stays valid")

        subscriber.goto(f"{live_server}/my/certificates/{row.id}?lang=en")
        expect(subscriber.locator("main")).to_contain_text("The new one is not in place")
        subscriber.get_by_label("Reason").select_option("key_compromise")
        subscriber.get_by_role("button", name="Ask to revoke the certificate").click()

        page.goto(f"{live_server}/ra/certificates/{row.id}?lang=en")
        expect(page.get_by_label("Reason")).to_have_value("key_compromise")
        page.get_by_role("button", name="Revoke the certificate").click()
        expect(page.locator(".danger")).to_contain_text("This certificate is revoked")
        work()
        revoked = _ask(page, live_server, certificate, issuer)
        assert revoked.certificate_status is ocsp.OCSPCertStatus.REVOKED

        page.goto(f"{live_server}/ca/authorities/issuing-classical-{ra.tag}?lang=en")
        with page.expect_download() as download:
            page.get_by_role("link", name="Download the CRL").click()
        crl = x509.load_der_x509_crl(Path(download.value.path()).read_bytes())
        assert crl.get_revoked_certificate_by_serial_number(certificate.serial_number)
        assert crl.is_signature_valid(issuer.public_key())  # type: ignore[arg-type]
    context.close()


def test_revoke_a_ca(
    page: Page, live_app: Flask, live_server: str, live_registration: Registration
) -> None:
    """The form refuses another name than the CA's."""
    name = f"issuing-ml-dsa-{live_registration.tag}"
    page.goto(f"{live_server}/ca/authorities/{name}?lang=en")
    page.get_by_label("Reason").select_option("superseded")
    page.get_by_label(re.compile("Type the name of the CA")).fill("another")
    page.get_by_role("button", name=f"Propose to revoke {name}").click()
    expect(page.get_by_role("alert")).to_contain_text("Nothing was proposed")
