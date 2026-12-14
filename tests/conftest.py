# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared fixtures.

Tests that need PostgreSQL and Valkey read their URLs from
``TEST_DATABASE_URL`` and ``TEST_REDIS_URL``. Without them those
tests are skipped, unless ``TEST_REQUIRE_SERVICES=1`` (as in CI), which turns
the skip into a failure so that CI can never pass by skipping.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from typing import Any

import pytest
from flask import Flask
from flask.testing import FlaskClient

TEST_SECRET = "test-secret-key-not-for-production"


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the developer's AINECA_* variables and /etc config out of tests."""
    for name in list(os.environ):
        if name.startswith("AINECA_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("AINECA_CONFIG", os.devnull)


def make_app(**overrides: Any) -> Flask:
    """Create an application configured for tests."""
    from aineca import create_app

    settings: dict[str, Any] = {"SECRET_KEY": TEST_SECRET, "TESTING": True}
    settings.update(overrides)
    return create_app(settings)


@pytest.fixture
def app() -> Flask:
    return make_app()


@pytest.fixture
def client(app: Flask) -> FlaskClient:
    return app.test_client()


def _service_url(name: str) -> str:
    url = os.environ.get(name, "")
    if not url:
        message = f"{name} is not set"
        if os.environ.get("TEST_REQUIRE_SERVICES") == "1":
            pytest.fail(message)
        pytest.skip(message)
    return url


@pytest.fixture
def database_url() -> str:
    return _service_url("TEST_DATABASE_URL")


@pytest.fixture
def redis_url() -> Iterator[str]:
    url = _service_url("TEST_REDIS_URL")
    from redis import Redis

    client = Redis.from_url(url)
    client.flushdb()
    yield url
    client.flushdb()


@pytest.fixture
def service_app(database_url: str, redis_url: str) -> Flask:
    return make_app(DATABASE_URL=database_url, REDIS_URL=redis_url, DEMO_MODE=True)
