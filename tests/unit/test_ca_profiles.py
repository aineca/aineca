# SPDX-License-Identifier: GPL-3.0-or-later
"""CA certificate profiles: rules, the file that carries one, pages and API."""

from __future__ import annotations

import hashlib
import html
import json
import re
from typing import Any

import pytest
from cryptography import x509
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError
from werkzeug.test import TestResponse

from aineca import audit
from aineca.db import get_session
from aineca.jobs import get_redis
from aineca.profiles import ProfileError, ca
from tests.conftest import api_headers, done_code, sign_in

FIXED = {"rule": "fixed", "value": "Example"}


def _content(kind: str = "subordinate", **changes: Any) -> dict[str, Any]:
    return {**ca.template(kind), "title": "CA", **changes}


def _problems(kind: str = "subordinate", **changes: Any) -> set[tuple[str, str]]:
    with pytest.raises(ProfileError) as caught:
        ca.parse(_content(kind, **changes))
    return {(p.field, p.code) for p in caught.value.problems}


@pytest.mark.parametrize("kind", ca.KINDS)
def test_templates_are_valid(kind: str) -> None:
    spec = ca.parse(_content(kind))
    assert spec.hierarchies == ("classical",)
    assert ca.load(spec.content()) == spec


@pytest.mark.parametrize(
    ("kind", "changes", "expected"),
    [
        ("root", {"title": " "}, ("title", "title")),
        ("root", {"key_types": []}, ("key_types", "key-types")),
        ("root", {"key_types": ["ec-p256"]}, ("key_types", "unknown")),
        ("root", {"key_types": ["rsa-2048", "ec-p384"]}, ("key_types", "unknown")),
        ("root", {"subject": {}}, ("subject.CN", "ca-name")),
        ("root", {"path_length": 0}, ("path_length", "path-length")),
        ("root", {"max_years": 31}, ("max_years", "years-root")),
        ("root", {"crl_url": "http://a.example/x"}, ("crl_url", "root-address")),
        ("subordinate", {"path_length": 6}, ("path_length", "path-length")),
        ("subordinate", {"path_length": "1"}, ("path_length", "path-length")),
        ("subordinate", {"max_years": 16}, ("max_years", "years-subordinate")),
        ("subordinate", {"default_years": 11}, ("default_years", "default-years")),
        ("subordinate", {"crl_url": "https://a.example/x"}, ("crl_url", "address")),
        ("subordinate", {"crl_url": "http://a.example/a b"}, ("crl_url", "address")),
        ("subordinate", {"issuer_url": "http://"}, ("issuer_url", "address")),
        ("subordinate", {"issuer_url": "http://me@a.example/"}, ("issuer_url", "address")),
        (
            "subordinate",
            {"key_types": ["ec-p384", "ml-dsa-87"], "crl_url": "http://a.example/x"},
            ("key_types", "one-hierarchy"),
        ),
    ],
)
def test_wrong_contents_are_refused(
    kind: str, changes: dict[str, Any], expected: tuple[str, str]
) -> None:
    assert expected in _problems(kind, **changes)


def test_a_profile_is_for_a_ca() -> None:
    with pytest.raises(ProfileError) as caught:
        ca.parse({**_content(), "kind": "leaf"})
    assert [(p.field, p.code) for p in caught.value.problems] == [("kind", "unknown")]


# The file --------------------------------------------------------------------------------


def _file(**changes: Any) -> ca.ProfileFile:
    return ca.ProfileFile("issuing", 3, ca.parse(_content(**changes)))


def test_the_file_comes_back_unchanged() -> None:
    made = _file(description="Écrit à la main", crl_url="http://pki.example.org/root.crl")
    assert made.sha256 == hashlib.sha256(made.dump()).hexdigest()
    spaced = ":".join(made.sha256[i : i + 2] for i in range(0, 64, 2)).upper()
    assert ca.read_file(made.dump(), spaced) == made


def _read(data: bytes) -> str:
    with pytest.raises(ca.ProfileFileError) as caught:
        ca.read_file(data, hashlib.sha256(data).hexdigest())
    return str(caught.value)


def test_another_file_is_refused() -> None:
    made = _file()
    with pytest.raises(ca.ProfileFileError, match="not the one given"):
        ca.read_file(made.dump().replace(b"ec-p384", b"ec-p521"), made.sha256)
    with pytest.raises(ca.ProfileFileError, match="not the one given"):
        ca.read_file(made.dump(), "")
    for data in (b"", b"[]", b"\xff", b"{}", b'{"format": "other"}', b"null", b"1"):
        assert "not a CA certificate profile" in _read(data)


def test_a_newer_file_is_never_half_understood() -> None:
    document = json.loads(_file().dump())
    document["content"]["name_constraints"] = ["example.org"]
    assert "newer AINECA" in _read(json.dumps(document).encode())
    document = {**json.loads(_file().dump()), "format_version": 2}
    assert "newer AINECA" in _read(json.dumps(document).encode())


@pytest.mark.parametrize(
    "changes",
    [{"key_types": ["ec-p256"]}, {"key_types": [[]]}, {"subject": {"CN": 1}}, {"max_years": 99}],
)
def test_the_rules_hold_for_a_file_made_by_hand(changes: dict[str, Any]) -> None:
    document = json.loads(_file().dump())
    document["content"].update(changes)
    assert "refused" in _read(json.dumps(document).encode())


# Names -----------------------------------------------------------------------------------


def _name(rules: dict[str, Any], wanted: str, *, complete: bool = True) -> str:
    spec = ca.parse(_content(subject={"CN": {"rule": "required"}, **rules}))
    name = x509.Name.from_rfc4514_string(wanted)
    return ca.subject(spec, name, complete=complete).rfc4514_string()


def test_fixed_attributes_complete_the_name() -> None:
    rules = {"O": FIXED, "C": {"rule": "fixed", "value": "FR"}, "OU": {"rule": "optional"}}
    assert _name(rules, "CN=A") == "CN=A,O=Example,C=FR"
    assert _name(rules, "CN=A,OU=B") == "CN=A,OU=B,O=Example,C=FR"
    # A name that is complete already keeps its order.
    assert _name(rules, "O=Example,CN=A,C=FR") == "O=Example,CN=A,C=FR"


@pytest.mark.parametrize(
    ("wanted", "complete", "message"),
    [
        ("CN=A", False, "requires O=Example"),
        ("CN=A,O=Other", True, "wants O=Example"),
        ("O=Example", True, "requires CN"),
        ("CN=A,L=Paris,O=Example", True, "does not allow L"),
        ("CN=A,CN=B,O=Example", True, "twice"),
        (f"CN=A,ST={'A' * 129},O=Example", True, "too long"),
    ],
)
def test_other_names_are_refused(wanted: str, complete: bool, message: str) -> None:
    with pytest.raises(ca.SubjectRefusedError, match=message):
        _name({"O": FIXED, "ST": {"rule": "optional"}}, wanted, complete=complete)


# Pages and API ---------------------------------------------------------------------------


@pytest.fixture
def app(db_app: Flask) -> Flask:
    db_app.config["WTF_CSRF_ENABLED"] = False
    return db_app


@pytest.fixture
def client(app: Flask) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, "carole", ("ca",))
    return client


def _form(**changes: Any) -> dict[str, Any]:
    return {
        "name": "issuing",
        "title": "Issuing CAs",
        "key_types": ["ec-p384"],
        "subject-CN-rule": "required",
        "subject-O-rule": "fixed",
        "subject-O-value": "Example",
        "path_length": "0",
        "max_years": "10",
        "default_years": "8",
        "crl_url": "http://pki.example.org/root.crl",
        **changes,
    }


URL = "/ca/ca-profiles"


@pytest.mark.services
def test_create_change_and_download(app: Flask, client: FlaskClient) -> None:
    made = client.post(f"{URL}/new/subordinate", data=_form())
    assert made.headers["Location"].endswith(f"{URL}/issuing")
    assert done_code(client) == "created"
    page = client.get(f"{URL}/issuing").get_data(as_text=True)
    file = client.get(f"{URL}/issuing/versions/1/file")
    assert file.headers["Content-Disposition"] == "attachment; filename=issuing-v1.json"
    sha256 = hashlib.sha256(file.data).hexdigest()
    assert f"--profile-sha256 {sha256}" in page
    spec = ca.read_file(file.data, sha256).spec
    assert (spec.kind, spec.path_length, spec.default_years) == ("subordinate", 0, 8)

    changed = client.post(f"{URL}/issuing/edit", data=_form(base="1", path_length="1"))
    assert changed.status_code == 303
    assert done_code(client) == "saved"
    same = client.post(f"{URL}/issuing/edit", data=_form(base="2", path_length="1"))
    assert same.status_code == 303
    assert done_code(client) == "unchanged"
    stale = client.post(f"{URL}/issuing/edit", data=_form(base="1"))
    assert stale.status_code == 409
    # An earlier version, and its file, stay as they were.
    assert client.get(f"{URL}/issuing/versions/1/file").data == file.data
    old = client.get(f"{URL}/issuing/versions/1").get_data(as_text=True)
    assert "This is an earlier version." in old
    assert client.get(f"{URL}/issuing/versions/9").status_code == 404

    client.post(f"{URL}/issuing/state", data={"active": "0"})
    assert client.get(f"{URL}/issuing/versions/1/file").status_code == 404
    assert "its file is not offered" in client.get(f"{URL}/issuing").get_data(as_text=True)
    with app.app_context():
        entries = audit.list_entries(get_session(), audit.EntryFilter(), 50)
        found = [e for e in reversed(entries) if e.action.startswith("ca-profile.")]
    assert [e.action.partition(".")[2] for e in found] == ["create", "update", "disable"]
    assert found[0].details["file_sha256"] == sha256
    assert found[1].details["changes"] == {"path_length": {"before": 0, "after": 1}}


@pytest.mark.services
def test_refused_forms(client: FlaskClient) -> None:
    refused = client.post(f"{URL}/new/root", data=_form(name="Bad Name", max_years="40"))
    html = refused.get_data(as_text=True)
    assert refused.status_code == 400
    for message in (
        "A name has 1 to 64",
        "Choose one of the levels offered.",
        "Choose from 1 to 30 years.",
        "leave the addresses empty",
    ):
        assert message in html
    assert client.get(f"{URL}/new/leaf").status_code == 404
    client.post(f"{URL}/new/subordinate", data=_form())
    again = client.post(f"{URL}/new/subordinate", data=_form())
    assert "This name is taken." in again.get_data(as_text=True)


@pytest.mark.services
def test_versions_are_immutable(app: Flask, client: FlaskClient) -> None:
    client.post(f"{URL}/new/subordinate", data=_form())
    for statement in (
        "UPDATE ca_profile_versions SET author = 'x'",
        "DELETE FROM ca_profile_versions",
        "TRUNCATE ca_profile_versions",
    ):
        with app.app_context(), pytest.raises(ProgrammingError, match="cannot be changed"):
            get_session().execute(text(statement))


@pytest.mark.services
def test_api(app: Flask) -> None:
    client, url = app.test_client(), "/api/v1/ca-profiles"
    headers = api_headers(app, "robot", ("ca",))
    body = {"name": "root", "content": _content("root")}
    made = client.post(url, json=body, headers=headers)
    assert made.status_code == 201, made.json
    assert client.post(url, json=body, headers=headers).status_code == 409
    weak = {"name": "weak", "content": _content("root", max_years=40)}
    refused = client.post(url, json=weak, headers=headers)
    assert (refused.status_code, list(refused.json["errors"])) == (422, ["max_years"])
    change = {"base_version": 1, "content": _content("root", path_length=1)}
    changed = client.put(f"{url}/root", json=change, headers=headers)
    assert (changed.json["version"], changed.json["content"]["path_length"]) == (2, 1)
    assert client.put(f"{url}/root", json=change, headers=headers).status_code == 409
    other = {"base_version": 2, "content": _content("subordinate")}
    kind = client.put(f"{url}/root", json=other, headers=headers)
    assert (kind.status_code, list(kind.json["errors"])) == (422, ["kind"])
    versions = client.get(f"{url}/root/versions", headers=headers).json
    assert [v["number"] for v in versions] == [2, 1]
    read = ca.read_file(versions[0]["file"].encode(), versions[0]["file_sha256"])
    assert (read.name, read.version, read.spec.path_length) == ("root", 2, 1)
    off = client.patch(f"{url}/root", json={"active": False}, headers=headers)
    assert off.json["active"] is False
    assert [p["name"] for p in client.get(url, headers=headers).json] == ["root"]
    assert client.get(f"{url}/nothing", headers=headers).status_code == 404


# Download by a command -------------------------------------------------------------------


@pytest.fixture
def made(app: Flask, client: FlaskClient) -> Flask:
    """The profile "issuing", on an AINECA that knows its address."""
    app.config["PUBLIC_URL"] = "https://pki.example.org"
    client.post(f"{URL}/new/subordinate", data=_form())
    return app


def _command(client: FlaskClient) -> tuple[str, str, str]:
    """Make a command; its path, its token and the page."""
    page = html.unescape(client.post(f"{URL}/issuing/versions/1/command").get_data(as_text=True))
    token = re.search(r"Authorization: Bearer ([\w-]{43})\"", page)
    address = re.search(r"https://pki\.example\.org(/\S+)", page)
    assert token is not None
    assert address is not None
    return address[1], token[1], page


def _fetch(app: Flask, path: str, token: str, method: str = "GET") -> TestResponse:
    """What curl does: no session, only the token."""
    return app.test_client().open(path, method=method, headers={"Authorization": f"Bearer {token}"})


@pytest.mark.services
def test_a_command_downloads_once(made: Flask, client: FlaskClient) -> None:
    path, token, page = _command(client)
    assert path == f"{URL}/issuing/versions/1/issuing-v1.json"
    assert token not in path
    # HEAD, as "curl -I" sends, does not use it up.
    assert _fetch(made, path, token, "HEAD").status_code == 405
    file = _fetch(made, path, token)
    sha256 = hashlib.sha256(file.data).hexdigest()
    assert file.status_code == 200
    assert f'echo "{sha256}  issuing-v1.json" | sha256sum -c' in page
    assert ca.read_file(file.data, sha256).name == "issuing"
    again = _fetch(made, path, token)
    assert (again.status_code, again.mimetype) == (401, "text/plain")
    assert token not in client.get(f"{URL}/issuing/versions/1").get_data(as_text=True)
    with made.app_context():
        entries = audit.list_entries(get_session(), audit.EntryFilter(), 50)
        found = [e for e in reversed(entries) if e.action.startswith("ca-profile.download.")]
    assert [(e.action.rpartition(".")[2], e.actor) for e in found] == [
        ("allow", "carole"),
        ("use", "anonymous@127.0.0.1"),
    ]
    assert found[1].details == {"version": 1, "file_sha256": sha256, "allowed_by": "carole"}
    assert token not in str([e.details for e in found])


@pytest.mark.services
def test_a_command_is_for_one_file_and_a_short_time(made: Flask, client: FlaskClient) -> None:
    client.post(f"{URL}/issuing/edit", data=_form(base="1", path_length="1"))
    path, token, _page = _command(client)
    assert _fetch(made, path.replace("1/issuing-v1", "2/issuing-v2"), token).status_code == 401
    path, token, _page = _command(client)
    with made.app_context():
        redis = get_redis()
        (key,) = [
            k
            for k in redis.scan_iter("aineca:ca-profile-download:*")
            if k.decode().endswith(hashlib.sha256(token.encode()).hexdigest())
        ]
        assert 0 < redis.ttl(key) <= 15 * 60
        assert token.encode() not in key + redis.get(key)
        redis.delete(key)  # as Valkey does when the time is over
    assert _fetch(made, path, token).status_code == 401
    odd = ("Bearer " + "a" * 2000, "Bearer a\u202eb")
    for header in (
        {},
        {"Authorization": "Basic eDp4"},
        {"Authorization": "Bearer "},
        *({"Authorization": value} for value in odd),
    ):
        refused = made.test_client().get(path, headers=header)
        assert refused.status_code == 401
        assert refused.mimetype == "text/plain"
    # Being signed in does not replace the token.
    assert client.get(path).status_code == 401


@pytest.mark.services
def test_a_disabled_profile_gives_no_command(made: Flask, client: FlaskClient) -> None:
    path, token, _page = _command(client)
    client.post(f"{URL}/issuing/state", data={"active": "0"})
    assert _fetch(made, path, token).status_code == 404
    assert client.post(f"{URL}/issuing/versions/1/command").status_code == 409


@pytest.mark.services
def test_a_command_needs_an_address_and_the_ca_role(made: Flask, client: FlaskClient) -> None:
    other = made.test_client()
    sign_in(made, other, "olga", ("ra", "auditor"))
    assert other.post(f"{URL}/issuing/versions/1/command").status_code == 403
    made.config["PUBLIC_URL"] = ""
    refused = client.post(f"{URL}/issuing/versions/1/command")
    assert refused.status_code == 409
    assert "public_url" in refused.get_data(as_text=True)


@pytest.mark.services
def test_the_api_allows_a_download(made: Flask) -> None:
    headers = api_headers(made, "robot", ("ca",))
    url = "/api/v1/ca-profiles/issuing/versions"
    found = made.test_client().post(
        f"{url}/1/downloads", headers=headers, content_type="application/json"
    )
    assert found.status_code == 201
    body = found.json
    path = body["url"].removeprefix("https://pki.example.org")
    file = _fetch(made, path, body["token"])
    assert hashlib.sha256(file.data).hexdigest() == body["file_sha256"]
    assert body["filename"] == "issuing-v1.json"
    assert (
        made.test_client()
        .post(f"{url}/9/downloads", headers=headers, content_type="application/json")
        .status_code
        == 404
    )
