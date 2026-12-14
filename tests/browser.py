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
from collections.abc import Iterator
from dataclasses import dataclass, field

import pytest
from playwright.sync_api import ConsoleMessage, Page
from werkzeug.serving import make_server

from tests.conftest import TEST_SECRET, make_app

# Pages every role shows, with their English and French headings.
PLACEHOLDER_PAGES = {
    "/": ("Public portal", "Portail public"),
    "/ra/": ("Registration authority", "Autorité d'enregistrement"),
    "/ca/": ("Certification authority", "Autorité de certification"),
    "/admin/": ("Administration", "Administration"),
    "/api/": ("REST API", "API REST"),
    "/protocols/": ("Enrolment protocols", "Protocoles d'inscription"),
    "/help/": ("AINECA help", "Aide d'AINECA"),
}


@pytest.fixture(scope="session")
def live_server() -> Iterator[str]:
    """Serve the application on a free local port for the whole session."""
    database_url = os.environ.get("TEST_DATABASE_URL", "")
    redis_url = os.environ.get("TEST_REDIS_URL", "")
    if not (database_url and redis_url):
        message = "TEST_DATABASE_URL and TEST_REDIS_URL are required"
        if os.environ.get("TEST_REQUIRE_SERVICES") == "1":
            pytest.fail(message)
        pytest.skip(message)
    os.environ.setdefault("AINECA_CONFIG", os.devnull)
    app = make_app(DATABASE_URL=database_url, REDIS_URL=redis_url, DEMO_MODE=True)
    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.fixture(scope="session")
def worker(live_server: str) -> Iterator[None]:
    """Run an aineca-worker subprocess against the test services."""
    executable = shutil.which("aineca-worker")
    assert executable, "aineca-worker is not installed"
    env = {
        "PATH": os.environ.get("PATH", ""),
        "AINECA_CONFIG": os.devnull,
        "AINECA_SECRET_KEY": TEST_SECRET,
        "AINECA_DATABASE_URL": os.environ["TEST_DATABASE_URL"],
        "AINECA_REDIS_URL": os.environ["TEST_REDIS_URL"],
    }
    process = subprocess.Popen([executable], env=env)
    yield
    process.terminate()
    process.wait(timeout=10)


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
