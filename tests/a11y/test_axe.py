# SPDX-License-Identifier: GPL-3.0-or-later
"""axe-core accessibility checks against WCAG 2.2 AA, in both themes."""

from __future__ import annotations

import dataclasses
import uuid
from pathlib import Path
from typing import Any

import pytest
from flask import Flask
from playwright.sync_api import Browser, Page

from tests.browser import (
    PLACEHOLDER_PAGES,
    Registration,
    revocation_status,
    self_registration,
    setup_links_by_mail,
    two_approvals,
)
from tests.conftest import fingerprint_of
from tests.pki import make_ca
from tests.registration import (
    allow,
    approve,
    certificate_of,
    file_request,
    make_csr,
    run_signer,
)
from tests.smtp import mail_server, run_jobs, start_worker, stop_workers

AXE = Path(__file__).parent / "vendor" / "axe.min.js"
WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]
PAGES = [
    *PLACEHOLDER_PAGES,
    "/help/ca",
    "/help/admin",
    "/ca/import",
    "/ca/ca-profiles/",
    "/ca/ca-profiles/new/root",
    "/ca/ca-profiles/new/subordinate",
    "/ca/profiles/",
    "/ca/profiles/new",
    "/ca/profiles/new?template=tls-server",
    "/ca/officers/",
    "/ra/?status=all",
    "/ra/certificates",
    "/ra/revocations",
    "/ra/subscribers/",
    "/ra/subscribers/new",
    "/admin/demo-job",
    "/admin/audit/checkpoints",
    "/admin/audit/import",
    "/admin/users/",
    "/admin/users/new",
    "/admin/users/browser",
    "/account/",
    "/admin/settings",
    "/account/totp",
    "/does-not-exist",
]


def _violations(page: Page) -> list[dict[str, Any]]:
    page.add_script_tag(path=str(AXE))
    result: dict[str, Any] = page.evaluate(
        "tags => axe.run(document, {runOnly: {type: 'tag', values: tags}})", WCAG_TAGS
    )
    return list(result["violations"])


def _describe(violations: list[dict[str, Any]]) -> str:
    lines = []
    for violation in violations:
        lines.append(f"{violation['id']} ({violation['impact']}): {violation['help']}")
        lines.extend(
            f"    {node['target']}: {node['failureSummary']}" for node in violation["nodes"]
        )
    return "\n".join(lines)


@pytest.fixture(params=["light", "dark"])
def themed_page(
    request: pytest.FixtureRequest, browser: Browser, signed_in_state: dict[str, Any]
) -> Any:
    # axe is injected as a script, which the application's CSP rightly forbids.
    context = browser.new_context(
        color_scheme=request.param, bypass_csp=True, storage_state=signed_in_state
    )
    yield context.new_page()
    context.close()


@pytest.fixture(params=["light", "dark"])
def anonymous_page(request: pytest.FixtureRequest, browser: Browser) -> Any:
    context = browser.new_context(color_scheme=request.param, bypass_csp=True)
    yield context.new_page()
    context.close()


@pytest.mark.parametrize("lang", ["en", "fr"])
@pytest.mark.parametrize("path", PAGES)
def test_no_wcag_violations(themed_page: Page, live_server: str, path: str, lang: str) -> None:
    themed_page.goto(f"{live_server}{path}{'&' if '?' in path else '?'}lang={lang}")
    violations = _violations(themed_page)
    assert not violations, _describe(violations)


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_the_folded_menu_on_a_phone(themed_page: Page, live_server: str, lang: str) -> None:
    themed_page.set_viewport_size({"width": 320, "height": 640})
    themed_page.goto(f"{live_server}/ra/certificates?lang={lang}")
    folded = _violations(themed_page)
    assert not folded, _describe(folded)
    themed_page.locator("#menu-toggle").click()
    opened = _violations(themed_page)
    assert not opened, _describe(opened)


@pytest.mark.parametrize("target", ["light", "dark"])
def test_explicit_theme_choice(browser: Browser, live_server: str, target: str) -> None:
    """The toggle's explicit choice, against the opposite system setting."""
    system = "dark" if target == "light" else "light"
    context = browser.new_context(color_scheme=system, bypass_csp=True)
    page = context.new_page()
    page.goto(f"{live_server}/")
    page.locator("#theme-toggle").click()
    assert page.get_attribute("html", "data-theme") == target
    violations = _violations(page)
    context.close()
    assert not violations, _describe(violations)


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_audit_log_pages(themed_page: Page, live_app: Flask, live_server: str, lang: str) -> None:
    """The audit log with entries, a verification report and an entry page."""
    themed_page.goto(f"{live_server}/admin/audit/?lang={lang}")
    themed_page.locator("form[action$='/verify'] button").click()
    themed_page.locator("#audit-verification").wait_for()
    violations = _violations(themed_page)
    assert not violations, _describe(violations)
    # Run here, not by a worker of the module's: it would take the other tests' messages.
    run_jobs(live_app)
    themed_page.locator("#audit-result .report").wait_for()
    violations = _violations(themed_page)
    assert not violations, _describe(violations)
    # The verification's own page, as without htmx.
    number = themed_page.locator("#audit-verification").get_attribute("data-number")
    themed_page.goto(f"{live_server}/admin/audit/verifications/{number}?lang={lang}")
    themed_page.locator("#audit-verification .report").wait_for()
    violations = _violations(themed_page)
    assert not violations, _describe(violations)
    themed_page.goto(f"{live_server}/admin/audit/?lang={lang}")
    violations = _violations(themed_page)
    assert not violations, _describe(violations)
    themed_page.locator("#audit-entries tbody a").first.click()
    themed_page.wait_for_url("**/admin/audit/entries/*")
    violations = _violations(themed_page)
    assert not violations, _describe(violations)
    themed_page.set_viewport_size({"width": 320, "height": 640})
    violations = _violations(themed_page)
    assert not violations, _describe(violations)


def _check(page: Page) -> None:
    violations = _violations(page)
    assert not violations, _describe(violations)


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_sign_in_and_setup_pages(
    anonymous_page: Page, live_app: Flask, live_server: str, lang: str
) -> None:
    """The pages before a session exists: sign-in, both setup steps."""
    from aineca.auth import accounts
    from aineca.db import get_session

    anonymous_page.goto(f"{live_server}/login?lang={lang}")
    _check(anonymous_page)
    anonymous_page.fill("#username", "nobody")
    anonymous_page.fill("#password", "wrong password, surely")
    anonymous_page.locator("form[action='/login'] button").click()
    anonymous_page.locator(".report--error").wait_for()
    _check(anonymous_page)
    with live_app.app_context():
        _user, secret = accounts.create(
            get_session(), actor="a11y", username=f"setup-{lang}-{id(anonymous_page)}", roles=[]
        )
        get_session().commit()
    anonymous_page.goto(f"{live_server}/setup/{secret}?lang={lang}")
    _check(anonymous_page)
    anonymous_page.fill("#password", "correct horse battery staple")
    anonymous_page.fill("#confirm", "correct horse battery staple")
    anonymous_page.locator("form button[type=submit]").click()
    anonymous_page.wait_for_url("**/factor")
    _check(anonymous_page)


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_authority_and_legacy_profile_pages(
    themed_page: Page, live_app: Flask, live_server: str, lang: str
) -> None:
    """A CA, the red pages of a legacy profile, and the form with its errors."""
    from aineca import authorities, dual, nominations
    from aineca.auth import accounts
    from aineca.db import get_session
    from aineca.profiles import store, templates

    tag = uuid.uuid4().hex[:8]
    with live_app.app_context():
        session = get_session()
        root = make_ca(f"Root {tag}")
        for name, ca in ((f"r-{tag}", root), (f"i-{tag}", make_ca(f"Issuing {tag}", root))):
            authorities.import_certificate(
                session,
                actor="a11y",
                name=name,
                data=ca.pem,
                expected_sha256=fingerprint_of(ca.pem),
            )
        content = {
            **templates.content("email"),
            "title": "Mail",
            "authorities": {"classical": f"i-{tag}"},
            "legacy_key_types": ["rsa-2048"],
            "legacy_reason": "Old smart cards",
        }
        profile = store.create(session, actor="a11y", name=f"mail-{tag}", content=content)
        # Created disabled, as its exception waits for two CA administrators.
        proposer, _secret = accounts.create(
            session, actor="a11y", username=f"p-{tag}", roles=["ca"], agreement="server"
        )
        dual.propose_exception(
            session,
            profile,
            user=proposer,
            actor="a11y",
            base=1,
            # Wider, so that the page shows what changes.
            content={**content, "legacy_key_types": ["ec-p256", "rsa-2048"]},
            why="enable",
        )
        # And an account to make a CA administrator, the other one to reset.
        nominator, _secret = accounts.create(
            session, actor="a11y", username=f"a-{tag}", roles=["admin"]
        )
        nominee, _secret = accounts.create(
            session, actor="a11y", username=f"n-{tag}", roles=["auditor"]
        )
        nominations.propose_role(session, nominee, by=nominator, actor=f"a-{tag}")
        nominations.propose_reset(session, proposer, by=nominator, actor=f"a-{tag}")
        session.commit()
    for path in (
        "/ca/proposals",
        f"/admin/users/n-{tag}",
        "/ca/",
        "/authorities/",
        f"/ca/authorities/i-{tag}",
        f"/ca/authorities/i-{tag}/update",
        "/ca/profiles/",
        f"/ca/profiles/mail-{tag}",
        f"/ca/profiles/mail-{tag}/versions/1",
        f"/ca/profiles/mail-{tag}/edit",
    ):
        themed_page.goto(f"{live_server}{path}?lang={lang}")
        _check(themed_page)
    themed_page.fill("#legacy_reason", "")
    themed_page.fill("#subject-C-value", "france"[:2])
    themed_page.select_option("#subject-C-rule", "fixed")
    themed_page.locator("main form button[type=submit]").click()
    themed_page.locator(".report--error").wait_for()
    _check(themed_page)
    themed_page.set_viewport_size({"width": 320, "height": 640})
    _check(themed_page)
    width = themed_page.evaluate("document.documentElement.scrollWidth")
    assert width <= 320, "the form scrolls sideways"


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_ca_profile_pages(themed_page: Page, live_app: Flask, live_server: str, lang: str) -> None:
    """A CA profile, one of its versions, and the form with its errors."""
    from aineca.db import get_session
    from aineca.profiles import ca, ca_store

    name = f"sub-{uuid.uuid4().hex[:8]}"
    with live_app.app_context():
        content = {**ca.template("subordinate"), "title": "Issuing CAs"}
        ca_store.create(get_session(), actor="a11y", name=name, content=content)
        get_session().commit()
    for path in ("", f"{name}", f"{name}/versions/1", f"{name}/edit"):
        themed_page.goto(f"{live_server}/ca/ca-profiles/{path}?lang={lang}")
        _check(themed_page)
    themed_page.fill("#crl_url", "ftp://pki.example.org/root.crl")
    themed_page.locator("main form button[type=submit]").click()
    themed_page.locator(".report--error").wait_for()
    _check(themed_page)
    themed_page.set_viewport_size({"width": 320, "height": 640})
    themed_page.goto(f"{live_server}/ca/ca-profiles/{name}?lang={lang}")
    _check(themed_page)
    themed_page.locator("form[action*='/command'] button").click()
    themed_page.get_by_text("curl -fsS").wait_for()
    _check(themed_page)
    width = themed_page.evaluate("document.documentElement.scrollWidth")
    assert width <= 320, "the page scrolls sideways"


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_self_registration_pages(  # noqa: PLR0917
    themed_page: Page,
    anonymous_page: Page,
    live_app: Flask,
    live_server: str,
    live_registration: Registration,
    lang: str,
) -> None:
    """Every page between the portal and the password, the settings and the open profiles."""
    with mail_server() as mailbox, self_registration(live_app, live_registration, mailbox):
        for path in ("/", "/register/", "/register/sent"):
            anonymous_page.goto(f"{live_server}{path}?lang={lang}")
            _check(anonymous_page)
        anonymous_page.goto(f"{live_server}/register/")
        anonymous_page.fill("#email", f"{uuid.uuid4().hex}@example.org")
        anonymous_page.locator("main form button").click()
        anonymous_page.wait_for_url("**/register/sent")
        run_jobs(live_app)
        anonymous_page.goto(f"{live_server}{mailbox.link()}")
        _check(anonymous_page)
        anonymous_page.fill("#username", "browser")
        anonymous_page.locator("main form button").click()
        anonymous_page.locator(".report--error").wait_for()
        _check(anonymous_page)
        for path in ("/admin/settings", "/ra/subscribers/", "/account/"):
            themed_page.goto(f"{live_server}{path}?lang={lang}")
            _check(themed_page)
        themed_page.fill("#email", f"{uuid.uuid4().hex}@example.org")
        themed_page.locator("form[action='/account/email'] button").click()
        themed_page.locator(".status-message").wait_for()
        run_jobs(live_app)
        themed_page.goto(f"{live_server}{mailbox.link()}")
        _check(themed_page)


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_setup_link_pages(  # noqa: PLR0917
    themed_page: Page,
    anonymous_page: Page,
    live_app: Flask,
    live_server: str,
    live_registration: Registration,
    lang: str,
) -> None:
    """The box to send a setup link, the page that says where it went, and the page to ask again."""
    with mail_server() as mailbox, setup_links_by_mail(live_app, mailbox):
        for path in ("/login", "/setup-link/", "/setup-link/sent"):
            anonymous_page.goto(f"{live_server}{path}?lang={lang}")
            _check(anonymous_page)
        for path in ("/admin/users/new", "/ra/subscribers/new"):
            themed_page.goto(f"{live_server}{path}?lang={lang}")
            _check(themed_page)
        themed_page.fill("#username", f"mailed-{uuid.uuid4().hex[:8]}")
        themed_page.fill("#email", f"{uuid.uuid4().hex}@example.org")
        themed_page.check(f"input[name='profiles'][value='{live_registration.profile}']")
        themed_page.check("#send_link")
        themed_page.locator("main form button[type='submit']").click()
        themed_page.locator(".report--ok").wait_for()
        _check(themed_page)


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_mail_settings(themed_page: Page, live_app: Flask, live_server: str, lang: str) -> None:
    """A refused form, a server set from the page, and one whose password is missing."""
    from aineca import mail
    from aineca.db import get_session

    def configure(value: mail.Server | None) -> None:
        with live_app.app_context():
            session = get_session()
            mail.configure(session, actor="tests", value=value)
            session.commit()

    themed_page.goto(f"{live_server}/admin/settings?lang={lang}")
    themed_page.fill("#host", "smtp.example.org")
    themed_page.fill("#sender", "nobody")
    themed_page.locator("form[action='/admin/settings/mail'] button").click()
    themed_page.locator(".report--error").wait_for()
    _check(themed_page)
    server = mail.Server("smtp.example.org", 587, "starttls", "", "AINECA <pki@example.org>")
    try:
        for username in ("", "aineca"):
            configure(dataclasses.replace(server, username=username))
            themed_page.goto(f"{live_server}/admin/settings?lang={lang}")
            _check(themed_page)
        # A stopped worker, then each state of a test message.
        stop_workers(live_app)
        configure(dataclasses.replace(server, host="127.0.0.1", port=1))
        themed_page.goto(f"{live_server}/admin/settings?lang={lang}")
        _check(themed_page)
        start_worker(live_app)
        themed_page.fill("#to", "someone@example.org")
        themed_page.locator("form[action='/admin/settings/test-mail'] button").click()
        themed_page.locator("#mail-trial").wait_for()
        _check(themed_page)
        run_jobs(live_app)
        themed_page.locator("#mail-trial.report--error").wait_for()
        _check(themed_page)
    finally:
        configure(None)


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_certification_trees(
    anonymous_page: Page, live_app: Flask, live_server: str, lang: str
) -> None:
    """Three levels, every fingerprint shown, on wide and narrow screens."""
    from aineca import authorities
    from aineca.db import get_session

    tag = uuid.uuid4().hex[:8]
    root = make_ca(f"Root {tag}")
    policy = make_ca(f"Policy {tag}", root)
    tree = {"r": root, "p": policy, "i": make_ca(f"A {tag}", policy), "j": make_ca("B", policy)}
    with live_app.app_context():
        session = get_session()
        for name, ca in tree.items():
            authorities.import_certificate(
                session,
                actor="a11y",
                name=f"{name}-{tag}",
                data=ca.pem,
                expected_sha256=fingerprint_of(ca.pem),
            )
        session.commit()
    anonymous_page.goto(f"{live_server}/authorities/?lang={lang}")
    anonymous_page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true })")
    for width in (1280, 320):
        anonymous_page.set_viewport_size({"width": width, "height": 800})
        _check(anonymous_page)
        assert anonymous_page.evaluate("document.documentElement.scrollWidth") <= width
    assert anonymous_page.evaluate(
        "[...document.querySelectorAll('.tree')].every(t => t.scrollWidth <= t.clientWidth)"
    )


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_registration_pages(  # noqa: PLR0917
    themed_page: Page,
    browser: Browser,
    live_app: Flask,
    live_server: str,
    live_registration: Registration,
    lang: str,
) -> None:
    """Officers' and subscribers' pages with data, and the form with its errors."""
    from aineca import registration
    from aineca.db import get_session
    from aineca.models.ra import Certificate, CertificateRequest

    ra = live_registration
    csr = make_csr("www.example.org", ["www.example.org"])
    waiting = file_request(live_app, ra.subscriber, csr, ra.profile, comment="For the new site")
    done = file_request(live_app, ra.subscriber, csr, ra.profile)
    approve(live_app, done, "browser", reason="By phone")
    signing = file_request(live_app, ra.subscriber, csr, ra.profile, comment="Second server")
    run_signer(live_app)
    approve(live_app, signing, "browser")
    shared = two_approvals(live_app, ra)
    half = file_request(live_app, ra.subscriber, csr, shared)
    approve(live_app, half, "browser", reason="Called them")
    allow(live_app, ra.subscriber, [ra.profile])
    with live_app.app_context():
        request = get_session().get(CertificateRequest, done)
        assert request is not None
        assert request.certificate is not None
        certificate = request.certificate.id
    for path in (
        "/ra/",
        f"/ra/requests/{waiting}",
        f"/ra/requests/{signing}",
        f"/ra/requests/{done}",
        f"/ra/requests/{half}",
        "/ra/certificates",
        f"/ra/certificates/{certificate}",
        f"/ra/subscribers/{ra.subscriber}",
        f"/ca/profiles/{ra.profile}",
        f"/ca/profiles/{shared}",
        "/ca/officers/",
    ):
        themed_page.goto(f"{live_server}{path}?lang={lang}")
        _check(themed_page)
    with live_app.app_context():
        session = get_session()
        row = session.get(Certificate, certificate)
        assert row is not None
        registration.revoke(session, row, actor="a11y", reason="superseded")
        session.commit()
    theme = themed_page.evaluate("matchMedia('(prefers-color-scheme: dark)').matches")
    context = browser.new_context(
        color_scheme="dark" if theme else "light",
        bypass_csp=True,
        storage_state=ra.subscriber_state,
    )
    page = context.new_page()
    for path in (
        "/",
        "/my/",
        "/my/requests",
        f"/my/requests/{waiting}",
        f"/my/requests/{half}",
        f"/my/certificates/{certificate}",
        "/my/requests/new",
    ):
        page.goto(f"{live_server}{path}?lang={lang}")
        _check(page)
    page.fill("#csr", "nothing like a request")
    page.locator("main form button[type=submit]").click()
    page.locator(".report--error").wait_for()
    _check(page)
    page.set_viewport_size({"width": 320, "height": 640})
    _check(page)
    assert page.evaluate("document.documentElement.scrollWidth") <= 320
    context.close()


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_api_reference_open(themed_page: Page, live_server: str, lang: str) -> None:
    """Every call unfolded, on a narrow screen too."""
    themed_page.goto(f"{live_server}/api/?lang={lang}")
    themed_page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true })")
    _check(themed_page)
    themed_page.set_viewport_size({"width": 320, "height": 640})
    _check(themed_page)
    assert themed_page.evaluate("document.documentElement.scrollWidth") <= 320


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_revocation_pages(  # noqa: PLR0917
    themed_page: Page,
    browser: Browser,
    live_app: Flask,
    live_server: str,
    live_registration: Registration,
    tmp_path: Path,
    lang: str,
) -> None:
    """What a CA publishes, a revoked CA, and both sides of a revocation request."""
    from aineca import authorities, registration, revocation
    from aineca.db import get_session
    from aineca.models.ra import Certificate

    ra, tag = live_registration, uuid.uuid4().hex[:8]
    dark = themed_page.evaluate("matchMedia('(prefers-color-scheme: dark)').matches")
    context = browser.new_context(
        color_scheme="dark" if dark else "light",
        bypass_csp=True,
        storage_state=ra.subscriber_state,
    )
    mine = context.new_page()

    def check(page: Page, path: str) -> None:
        page.goto(f"{live_server}{path}?lang={lang}")
        _check(page)
        page.set_viewport_size({"width": 320, "height": 640})
        _check(page)
        assert page.evaluate("document.documentElement.scrollWidth") <= 320, path
        page.set_viewport_size({"width": 1280, "height": 720})

    with revocation_status(live_app, ra, tmp_path / "ocsp") as work:
        number = file_request(
            live_app, ra.subscriber, make_csr("www.example.org", ["www.example.org"]), ra.profile
        )
        approve(live_app, number, "browser")
        run_signer(live_app)
        work()
        certificate = certificate_of(live_app, number).id
        with live_app.app_context():
            session = get_session()
            root = make_ca(f"Root {tag}")
            for name, ca in ((f"r-{tag}", root), (f"i-{tag}", make_ca(f"Issuing {tag}", root))):
                authorities.import_certificate(
                    session,
                    actor="a11y",
                    name=name,
                    data=ca.pem,
                    expected_sha256=fingerprint_of(ca.pem),
                )
            # As the import of the root's CRL does.
            row = authorities.find(session, f"i-{tag}")
            assert row is not None
            row.revoked_at, row.revocation_reason = row.not_before, "ca_compromise"
            session.commit()
        check(mine, f"/my/certificates/{certificate}")
        with live_app.app_context():
            session = get_session()
            found = session.get(Certificate, certificate)
            assert found is not None
            registration.ask_revocation(
                session, found, actor=ra.subscriber, reason="key_compromise", comment="Laptop lost"
            )
            session.commit()
            assert revocation.publication(session, found.authority).responder is not None
        check(mine, f"/my/certificates/{certificate}")
        for path in (
            "/ra/revocations",
            f"/ra/certificates/{certificate}",
            f"/ca/authorities/issuing-classical-{ra.tag}",
            f"/ca/authorities/r-{tag}",
            f"/ca/authorities/r-{tag}/crl",
            f"/ca/authorities/i-{tag}",
        ):
            check(themed_page, path)
    context.close()


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_lookalike_warnings(  # noqa: PLR0917
    themed_page: Page,
    browser: Browser,
    live_app: Flask,
    live_server: str,
    live_registration: Registration,
    lang: str,
) -> None:
    """The warning about letters that look like others, also on a narrow screen."""
    ra = live_registration
    csr = make_csr("www.example.org", ["www.example.org", "xn--pple-43d.example.org"])
    allow(live_app, ra.subscriber, [ra.profile])
    number = file_request(live_app, ra.subscriber, csr, ra.profile)
    dark = themed_page.evaluate("matchMedia('(prefers-color-scheme: dark)').matches")
    context = browser.new_context(
        color_scheme="dark" if dark else "light",
        bypass_csp=True,
        storage_state=ra.subscriber_state,
    )
    for page, path in (
        (themed_page, f"/ra/requests/{number}"),
        (themed_page, "/ra/"),
        (context.new_page(), f"/my/requests/{number}"),
    ):
        for width in (1100, 320):
            page.set_viewport_size({"width": width, "height": 700})
            page.goto(f"{live_server}{path}?lang={lang}")
            page.get_by_text(
                "Lookalike letters" if lang == "en" else "homographes"
            ).first.wait_for()
            _check(page)
            assert page.evaluate("document.documentElement.scrollWidth") <= width
    context.close()


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_request_messages(  # noqa: PLR0917
    themed_page: Page,
    browser: Browser,
    live_app: Flask,
    live_server: str,
    live_registration: Registration,
    lang: str,
) -> None:
    """The messages on a request, for its author, its officers and the administrators."""
    from aineca import discussion
    from aineca.auth import accounts
    from aineca.db import get_session
    from aineca.models.ra import CertificateRequest

    ra = live_registration
    allow(live_app, ra.subscriber, [ra.profile])
    number = file_request(
        live_app, ra.subscriber, make_csr("www.example.org", ["www.example.org"]), ra.profile
    )
    with live_app.app_context():
        session = get_session()
        asked = session.get(CertificateRequest, number)
        assert asked is not None
        for name, body in (
            (ra.subscriber, "Which key type?\nhttps://example.org/" + "a-long-word" * 12),
            ("browser", "P-384, as the profile says."),
        ):
            author = accounts.find(session, name)
            assert author is not None
            discussion.write(session, asked, author, actor=name, body=body)
        session.commit()
    for path in (
        f"/ra/requests/{number}",
        "/admin/requests/",
        f"/admin/requests/{number}",
        "/admin/requests/?number=x",
    ):
        themed_page.goto(f"{live_server}{path}{'&' if '?' in path else '?'}lang={lang}")
        _check(themed_page)
    theme = themed_page.evaluate("matchMedia('(prefers-color-scheme: dark)').matches")
    context = browser.new_context(
        color_scheme="dark" if theme else "light",
        bypass_csp=True,
        storage_state=ra.subscriber_state,
    )
    page = context.new_page()
    page.set_viewport_size({"width": 320, "height": 640})
    page.goto(f"{live_server}/my/requests/{number}?lang={lang}")
    _check(page)
    assert page.evaluate("document.documentElement.scrollWidth") <= 320
    # Past the field's own limit, as a script would send it.
    page.evaluate("document.querySelector('#message').value = 'x'.repeat(2001)")
    page.locator("#messages button[type=submit]").click()
    page.locator(".report--error").wait_for()
    _check(page)
    context.close()
