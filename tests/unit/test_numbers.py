# SPDX-License-Identifier: GPL-3.0-or-later
"""Numbers the database cannot hold are refused politely, wherever they come from."""

from __future__ import annotations

import re
from collections.abc import Iterator

import pytest
from flask import Flask
from flask.testing import FlaskClient

from tests.conftest import api_headers, sign_in

pytestmark = pytest.mark.services

ROLES = ("admin", "ca", "ra", "auditor", "subscriber")
HUGE = (2**31, 2**63, 10**30)


@pytest.fixture
def app(db_app: Flask) -> Flask:
    db_app.config["WTF_CSRF_ENABLED"] = False
    return db_app


@pytest.fixture
def client(app: Flask) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, "everyone", ROLES)
    return client


def _numbered(app: Flask) -> Iterator[tuple[str, str]]:
    """Every route with a number in its address, and its methods."""
    for rule in app.url_map.iter_rules():
        if re.search(r"<(big)?int:", rule.rule):
            for method in sorted((rule.methods or set()) - {"HEAD", "OPTIONS"}):
                yield method, rule.rule


def test_huge_numbers_in_addresses_are_not_found(app: Flask, client: FlaskClient) -> None:
    """Every such route, so that a new one is covered too."""
    headers = api_headers(app, "robot", ROLES)
    routes = list(_numbered(app))
    assert len(routes) > 30
    for method, rule in routes:
        for number in (*HUGE, "9" * 5000):
            if number == 2**31 and "<bigint:" in rule:
                continue
            path = re.sub(r"<[^>]+>", "x", re.sub(r"<(big)?int:[^>]+>", str(number), rule))
            api = rule.startswith("/api/")
            response = (app.test_client() if api else client).open(
                path, method=method, headers=headers if api else {}
            )
            assert response.status_code == 404, (method, rule, str(number)[:40])


def test_largest_numbers_reach_the_database(app: Flask, client: FlaskClient) -> None:
    """The limit is the column's own: below it, the database answers."""
    for rule, largest in (("ra/requests", 2**31 - 1), ("admin/audit/entries", 2**63 - 1)):
        with app.test_request_context():
            assert app.url_map.bind("").match(f"/{rule}/{largest}")
        assert client.get(f"/{rule}/{largest}").status_code == 404


@pytest.mark.parametrize(
    "before", ["²", "٣", "x", "-1", "9" * 10, "9" * 30, "-" + "9" * 30, "9" * 5000]
)
@pytest.mark.parametrize(
    "path",
    [
        "/admin/audit/",
        "/admin/audit/checkpoints",
        "/ra/",
        "/ra/certificates",
        "/my/",
        "/my/requests",
    ],
)
def test_odd_page_addresses(client: FlaskClient, path: str, before: str) -> None:
    """A list whose address was changed by hand still opens."""
    assert client.get(path, query_string={"before": before}).status_code == 200


@pytest.mark.parametrize(
    "path",
    [
        "audit/entries",
        "audit/checkpoints",
        "my/requests",
        "my/certificates",
        "registration/requests",
        "registration/certificates",
    ],
)
def test_lists_in_the_api(app: Flask, path: str) -> None:
    headers = api_headers(app, "robot", ROLES)
    largest = 2**63 - 1 if path.startswith("audit") else 2**31 - 1
    client = app.test_client()
    for before, status in (
        (1, 200),
        (largest, 200),
        (0, 422),
        (largest + 1, 422),
        (-(10**30), 422),
    ):
        answer = client.get(f"/api/v1/{path}", query_string={"before": before}, headers=headers)
        assert answer.status_code == status, before
