# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared fixtures for the browser tests (tests/e2e and tests/a11y).

A live server runs the application in a thread; for the demo job, an
``aineca-worker`` subprocess consumes the queue. Both need the test services.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from flask import Flask
from playwright.sync_api import ConsoleMessage, Page
from redis import Redis
from werkzeug.serving import make_server

from aineca import signup
from aineca.auth import accounts
from aineca.db import get_session
from aineca.jobs import get_redis
from aineca.keystore import KeyAlgorithm
from aineca.keystore.software import Argon2Parameters, SoftwareKeyStore
from aineca.signer import service
from tests.conftest import TEST_SECRET, make_app, sign_in
from tests.registration import (
    SECRET,
    SignerStore,
    add_profile,
    allow,
    attach_everywhere,
    install,
    publish,
    rule,
    signer_store,
)
from tests.smtp import Mailbox, use

STAFF = ("admin", "ca", "ra", "auditor")

# Pages every role shows, with their English and French headings.
PLACEHOLDER_PAGES = {
    "/": ("Public portal", "Portail public"),
    "/authorities/": ("Certification trees", "Arbres de certification"),
    "/ra/": ("Registration authority", "Autorité d'enregistrement"),
    "/ca/": ("Certification authority", "Autorité de certification"),
    "/admin/": ("Administration", "Administration"),
    "/api/": ("REST API", "API REST"),
    "/protocols/": ("Enrolment protocols", "Protocoles d'inscription"),
    "/help/": ("AINECA help", "Aide d'AINECA"),
}


@pytest.fixture(scope="session")
def live_app() -> Flask:
    """The application the live server runs, on the migrated test database."""
    database_url = os.environ.get("TEST_DATABASE_URL", "")
    redis_url = os.environ.get("TEST_REDIS_URL", "")
    if not (database_url and redis_url):
        message = "TEST_DATABASE_URL and TEST_REDIS_URL are required"
        if os.environ.get("TEST_REQUIRE_SERVICES") == "1":
            pytest.fail(message)
        pytest.skip(message)
    os.environ.setdefault("AINECA_CONFIG", os.devnull)
    # Tables made again start their numbers again: jobs named after them (an
    # audit verification's) must not meet those of an earlier run.
    Redis.from_url(redis_url).flushdb()
    return make_app(DATABASE_URL=database_url, REDIS_URL=redis_url, DEMO_MODE=True)


@pytest.fixture(scope="session")
def live_server(live_app: Flask) -> Iterator[str]:
    """Serve the application on a free local port for the whole session.

    Its ``PUBLIC_URL`` is ``http://localhost:<port>``: WebAuthn needs a host
    name, not an IP address. Pages are opened at that address, since forms
    are accepted only from it.
    """
    server = make_server("127.0.0.1", 0, live_app, threaded=True)
    live_app.config["PUBLIC_URL"] = f"http://localhost:{server.server_port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield live_app.config["PUBLIC_URL"]
    server.shutdown()


@pytest.fixture(scope="session")
def signed_in_state(live_app: Flask, live_server: str) -> dict[str, Any]:
    """A browser storage state signed in as "browser", with every role but subscriber."""
    return _state(live_app, "browser")


def _state(app: Flask, username: str, roles: tuple[str, ...] = STAFF) -> dict[str, Any]:
    client = app.test_client()
    sign_in(app, client, username, roles)
    name = app.config["SESSION_COOKIE_NAME"]
    cookie = client.get_cookie(name)
    assert cookie is not None
    return {
        "cookies": [
            {
                "name": name,
                "value": cookie.value,
                "domain": "localhost",
                "path": "/",
                "httpOnly": True,
                "secure": True,
                "sameSite": "Lax",
            }
        ]
    }


@pytest.fixture(scope="session")
def browser_context_args(
    browser_context_args: dict[str, Any], signed_in_state: dict[str, Any]
) -> dict[str, Any]:
    """Every ``page`` starts signed in; tests of signing in make their own context."""
    return {**browser_context_args, "storage_state": signed_in_state}


@pytest.fixture(scope="module")
def worker(live_server: str) -> Iterator[None]:
    """Run an aineca-worker subprocess against the test services.

    It stops with the module: it would take the messages of other tests.
    """
    executable = shutil.which("aineca-worker")
    assert executable, "aineca-worker is not installed"
    env = {
        "PATH": os.environ.get("PATH", ""),
        "AINECA_CONFIG": os.devnull,
        "AINECA_SECRET_KEY": TEST_SECRET,
        "AINECA_DATABASE_URL": os.environ["TEST_DATABASE_URL"],
        "AINECA_REDIS_URL": os.environ["TEST_REDIS_URL"],
        # Like the live server: the worker runs the demo job in demo mode only.
        "AINECA_DEMO_MODE": "true",
    }
    process = subprocess.Popen([executable], env=env)
    yield
    process.terminate()
    process.wait(timeout=10)


@dataclass
class Registration:
    """A registration authority on the live server; every name ends with ``tag``."""

    tag: str
    profile: str
    subscriber: str
    subscriber_state: dict[str, Any]
    signer: SignerStore


@pytest.fixture(scope="session")
def live_registration(
    live_app: Flask,
    live_server: str,
    signed_in_state: dict[str, Any],
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[Registration]:
    """CAs, a profile, a subscriber, and a signer that tests run themselves."""
    with signer_store(
        tmp_path_factory.mktemp("signer") / "store", f"-{uuid.uuid4().hex[:8]}"
    ) as signer:
        tag = signer.suffix[1:]
        install(live_app, signer)
        profile, subscriber = f"web-{tag}", f"sam-{tag}"
        add_profile(live_app, profile, suffix=signer.suffix, self_approval=True, title=f"Web {tag}")
        state = _state(live_app, subscriber, ("subscriber",))
        attach_everywhere(live_app, "browser")
        allow(live_app, subscriber, [profile])
        yield Registration(tag, profile, subscriber, state, signer)
        service.detach()


def two_approvals(app: Flask, ra: Registration) -> str:
    """Add a profile that "browser" and a second officer, "otto-<tag>", approve together."""
    profile, second = f"two-{uuid.uuid4().hex[:8]}", f"otto-{ra.tag}"
    sign_in(app, app.test_client(), second, ("ra",))
    add_profile(app, profile, suffix=f"-{ra.tag}", title="Two approvals")
    rule(app, profile, 2, [second])
    allow(app, ra.subscriber, [ra.profile, profile])
    return profile


@contextmanager
def revocation_status(
    app: Flask, ra: Registration, directory: Path
) -> Iterator[Callable[[], None]]:
    """Set up the addresses and OCSP; what it yields lets both signers work."""
    kdf = Argon2Parameters(iterations=3, memory_kib=65536, lanes=1)
    SoftwareKeyStore.create("ocsp", directory, SECRET, kdf=kdf)
    ocsp = SoftwareKeyStore("ocsp", directory)
    stores = {"ocsp": {"backend": "software", "directory": str(directory)}}
    new = {"VALIDATION_URL": "http://pki.test", "OCSP_KEYSTORE": "ocsp", "KEYSTORES": stores}
    before = {key: app.config[key] for key in new}
    app.config.update(new)

    def work() -> None:
        for store in (ra.signer.store, ocsp):
            publish(app, store)
        service.attach(ra.signer.store)

    with ocsp.session(SECRET):
        ocsp.generate_key("ocsp-1", KeyAlgorithm.EC_P384)
        ocsp.generate_key("ocsp-1-pqc", KeyAlgorithm.ML_DSA_65)
        yield work
    app.config.update(before)


@contextmanager
def self_registration(app: Flask, ra: Registration, mailbox: Mailbox) -> Iterator[None]:
    """Open self-registration under the test profile, and close it after."""
    before = {key: app.config[key] for key in ("SMTP_HOST", "SMTP_PORT", "SMTP_SECURITY")}
    use(app, mailbox)

    def set_to(value: bool) -> None:
        with app.app_context():
            session = get_session()
            officer = accounts.find(session, "browser")
            assert officer is not None
            signup.allow(session, actor="tests", value=value)
            names = [ra.profile] if value else []
            signup.set_profiles(session, officer, actor="tests", names=names)
            session.commit()

    set_to(True)
    with app.app_context():
        # Every browser has the same address: start its hourly count again.
        get_redis().delete("aineca:signup:127.0.0.1")
    yield
    set_to(False)
    app.config.update(before)


@contextmanager
def setup_links_by_mail(app: Flask, mailbox: Mailbox) -> Iterator[None]:
    """Let subscribers' setup links go by e-mail, and stop it after."""
    before = {key: app.config[key] for key in ("SMTP_HOST", "SMTP_PORT", "SMTP_SECURITY")}
    use(app, mailbox)

    def set_to(value: bool) -> None:
        with app.app_context():
            signup.allow_setup_by_mail(get_session(), actor="tests", value=value)
            get_session().commit()

    set_to(True)
    with app.app_context():
        get_redis().delete("aineca:setup-link:127.0.0.1")
    yield
    set_to(False)
    app.config.update(before)


@dataclass
class BrowserErrors:
    """Console errors and uncaught exceptions seen by a page."""

    messages: list[str] = field(default_factory=list)

    def on_console(self, message: ConsoleMessage) -> None:
        if message.type == "error":
            self.messages.append(f"console: {message.text}")

    def on_page_error(self, error: object) -> None:
        self.messages.append(f"exception: {error}")


@pytest.fixture
def browser_errors(page: Page) -> Iterator[BrowserErrors]:
    """Collect JavaScript errors (including CSP violations); fail if any occur."""
    errors = BrowserErrors()
    page.on("console", errors.on_console)
    page.on("pageerror", errors.on_page_error)
    yield errors
    assert not errors.messages, "\n".join(errors.messages)
