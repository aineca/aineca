# SPDX-License-Identifier: GPL-3.0-or-later
"""API writes: never from a page of another site, always with a declared type."""

from __future__ import annotations

import pytest
from flask import Flask

from aineca.blueprints import api
from tests.conftest import api_headers

pytestmark = pytest.mark.services

VERIFY = "/api/v1/audit/verifications"
JSON = "application/json"


@pytest.fixture
def auditor(db_app: Flask) -> dict[str, str]:
    return api_headers(db_app, "aud", ("auditor",))


@pytest.mark.parametrize("site", ["cross-site", "same-site"])
def test_a_write_from_another_site_is_refused(
    db_app: Flask, auditor: dict[str, str], site: str
) -> None:
    client = db_app.test_client()
    headers = {**auditor, "Sec-Fetch-Site": site}
    assert client.post(VERIFY, headers=headers, content_type=JSON).status_code == 403
    # Reading stays open: only writes are refused.
    assert client.get("/api/v1/me", headers=headers).status_code == 200


@pytest.mark.parametrize("origin", ["https://evil.example", "null", "https://pki.example.org:8443"])
def test_a_write_with_a_foreign_origin_is_refused(
    db_app: Flask, auditor: dict[str, str], origin: str
) -> None:
    db_app.config["PUBLIC_URL"] = "https://pki.example.org"
    headers = {**auditor, "Origin": origin}
    response = db_app.test_client().post(VERIFY, headers=headers, content_type=JSON)
    assert response.status_code == 403


def test_programs_and_aineca_itself_may_write(db_app: Flask, auditor: dict[str, str]) -> None:
    db_app.config["PUBLIC_URL"] = "https://pki.example.org"
    client = db_app.test_client()
    # A program: no Origin, no Sec-Fetch-Site.
    assert client.post(VERIFY, headers=auditor, content_type=JSON).status_code == 200
    own = {**auditor, "Origin": "https://pki.example.org", "Sec-Fetch-Site": "same-origin"}
    assert client.post(VERIFY, headers=own, content_type=JSON).status_code == 200
    typed = {**auditor, "Sec-Fetch-Site": "none"}
    assert client.post(VERIFY, headers=typed, content_type=JSON).status_code == 200


@pytest.mark.parametrize(
    "content_type",
    [None, "text/plain", "application/x-www-form-urlencoded", "multipart/form-data"],
)
def test_a_write_must_say_it_sends_json(
    db_app: Flask, auditor: dict[str, str], content_type: str | None
) -> None:
    response = db_app.test_client().post(VERIFY, headers=auditor, content_type=content_type)
    assert response.status_code == 415
    assert "application/json" in response.get_json()["message"]


def test_a_file_is_sent_as_a_form(db_app: Flask) -> None:
    client, admin = db_app.test_client(), api_headers(db_app, "ada")
    url = "/api/v1/audit/imports"
    assert client.post(url, headers=admin, content_type=JSON).status_code == 415
    # The type is right: the call goes on, and is refused only for lack of a file.
    sent = client.post(url, headers=admin, content_type="multipart/form-data")
    assert sent.status_code == 422


def test_file_endpoints_are_those_of_the_spec(db_app: Flask) -> None:
    """Each endpoint the spec says takes a form is listed, and only those."""
    spec = db_app.extensions[api.EXTENSION].spec.to_dict()
    forms = {
        f"{method.upper()} {path}"
        for path, item in spec["paths"].items()
        for method, operation in item.items()
        if isinstance(operation, dict)
        and "multipart/form-data" in operation.get("requestBody", {}).get("content", {})
    }
    assert forms == {"POST /api/v1/audit/imports"}
    with db_app.test_request_context("/api/v1/audit/imports", method="POST"):
        from flask import request

        assert request.url_rule is not None
        assert request.url_rule.endpoint in api.FILE_ENDPOINTS
    assert len(api.FILE_ENDPOINTS) == len(forms)


def test_a_strange_fetch_site_is_refused(db_app: Flask, auditor: dict[str, str]) -> None:
    headers = {**auditor, "Sec-Fetch-Site": "elsewhere"}
    response = db_app.test_client().post(VERIFY, headers=headers, content_type=JSON)
    assert response.status_code == 400


def test_without_public_url_the_address_asked_for_counts(
    db_app: Flask, auditor: dict[str, str]
) -> None:
    db_app.config["PUBLIC_URL"] = ""
    client = db_app.test_client()
    page = {**auditor, "Origin": "https://localhost", "Sec-Fetch-Site": "same-origin"}
    assert client.post(VERIFY, headers=page, content_type=JSON).status_code == 200
    other = {**auditor, "Origin": "https://evil.example"}
    assert client.post(VERIFY, headers=other, content_type=JSON).status_code == 403


def test_the_reference_shows_the_type_on_every_write(db_app: Flask) -> None:
    from aineca.blueprints import _api_reference

    spec = db_app.extensions[api.EXTENSION].spec.to_dict()
    with db_app.test_request_context("/api/"):
        groups = _api_reference.groups(spec)
    writes = [op for group in groups for op in group.operations if op.method != "GET"]
    assert writes
    for op in writes:
        wanted = "-F " if op.body_type == "file" else '-H "Content-Type: application/json"'
        assert wanted in op.curl, op.id
