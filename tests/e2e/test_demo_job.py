# SPDX-License-Identifier: GPL-3.0-or-later
"""The demo job shows live progress, polled through htmx."""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, expect

from tests.browser import BrowserErrors


@pytest.mark.usefixtures("worker")
def test_demo_job_shows_live_progress(
    page: Page, live_server: str, browser_errors: BrowserErrors
) -> None:
    page.goto(f"{live_server}/admin/demo-job")
    page.get_by_role("button", name="Start a demo job").click()

    status = page.locator(".job-status")
    expect(status).to_be_visible()
    # Progress is seen strictly between 0 and 100 at least once, then completes.
    expect(status).to_have_attribute("data-job-status", "started", timeout=10_000)
    page.wait_for_function(
        "() => { const p = document.querySelector('#job-progress');"
        " return p && p.value > 0 && p.value < 100; }",
        timeout=10_000,
    )
    expect(status).to_have_attribute("data-job-status", "finished", timeout=20_000)
    expect(page.locator("#job-progress")).to_have_attribute("value", "100")
    expect(page.get_by_role("status")).to_have_text("Finished")
    # Polling stops once the job is over.
    expect(status).not_to_have_attribute("hx-trigger", "every 1s")
