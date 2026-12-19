# SPDX-License-Identifier: GPL-3.0-or-later
"""Nothing hostile gets past the door, whatever the route (ADR 0035).

The last tests go through every route, every field of the API and every module,
so that what is added later is covered without thinking of it.
"""

from __future__ import annotations

import ast
import io
import json
import logging
import re
import unicodedata
import urllib.parse
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select
from werkzeug.test import TestResponse

from aineca import audit, inputs
from aineca.audit import chain, syslog
from aineca.auth import accounts
from aineca.blueprints import _inputs
from aineca.db import get_session
from aineca.models.auth import User
from aineca.profiles import ProfileError
from aineca.signer import certificates
from tests.conftest import api_headers, sign_in
from tests.registration import make_csr

services = pytest.mark.services
ROOT = Path(__file__).resolve().parents[2]
ROLES = ("admin", "ca", "ra", "auditor", "subscriber")

NUL, SURROGATE, ESCAPE = "a\0b", "a\ud800b", "a\x1b[31mb"
OVERRIDE, ISOLATE = f"a{chr(0x202E)}b", f"a{chr(0x2066)}b"
BROKEN, NONCHARACTER = f"a{chr(0xFFFD)}b", f"a{chr(0xFFFF)}b"
UNUSABLE = {
    "nul": NUL,
    "surrogate": SURROGATE,
    "escape": ESCAPE,
    "delete": "a\x7fb",
    "c1": "a\x85b",
    "override": OVERRIDE,
    "isolate": ISOLATE,
    "broken": BROKEN,
    "noncharacter": NONCHARACTER,
}
# Accepted in a comment, not in a name.
HIDDEN = {
    "newline": "a\nb",
    "return": "a\rb",
    "tab": "a\tb",
    "zero-width": f"a{chr(0x200B)}b",
    "soft-hyphen": f"a{chr(0xAD)}b",
    "line-separator": f"a{chr(0x2028)}b",
    "tag": f"a{chr(0xE0041)}b",
    "private": f"a{chr(0xE000)}b",
    "unassigned": f"a{chr(0x0378)}b",
    "unassigned-astral": f"a{chr(0x2FFFD)}b",
}
cases = pytest.mark.parametrize("value", UNUSABLE.values(), ids=UNUSABLE)


# The rules ----------------------------------------------------------------------------


@cases
def test_unusable_characters(value: str) -> None:
    assert not inputs.is_usable(value)
    assert not inputs.is_line(value)
    for check in (inputs.line, inputs.prose):
        with pytest.raises(inputs.InputError) as caught:
            check(value)
        assert value not in str(caught.value)


@pytest.mark.parametrize("value", HIDDEN.values(), ids=HIDDEN)
def test_names_hide_nothing(value: str) -> None:
    with pytest.raises(inputs.InputError):
        inputs.line(value)
    assert inputs.prose(value)


@pytest.mark.parametrize(
    "value", ["Zoé d'Aÿ", "山田太郎", "Ελένη", "محمد", "O'Brien & Co", "🦆", "<b>"]
)
def test_names_of_the_world(value: str) -> None:
    """Markup included: escaping is for the page that shows it."""
    assert inputs.line(f"  {value} ") == value


def test_one_form_and_no_truncation() -> None:
    decomposed = unicodedata.normalize("NFD", "Zoé")
    assert inputs.line(decomposed) == "Zoé"
    assert inputs.prose("a\r\nb\rc ") == "a\nb\nc"
    assert inputs.line("x" * 64, 64) == "x" * 64
    for check in (inputs.line, inputs.prose):
        with pytest.raises(inputs.InputError, match="at most 64"):
            check("x" * 65, 64)


def test_whole_numbers() -> None:
    assert inputs.whole("397") == 397
    for text in ("", "-1", "1.5", "1e3", " 1", "²", "٣", "9" * 10, "9" * 5000):
        assert inputs.whole(text, -7) == -7


def test_visible_text_is_one_harmless_line() -> None:
    for value in (*UNUSABLE.values(), *HIDDEN.values()):
        shown = inputs.visible(value)
        assert inputs.is_line(shown)
        assert json.loads(f'"{shown}"') == value
    assert inputs.visible("Zoé") == "Zoé"


# Logs and certificates ------------------------------------------------------------------


def test_syslog_lines_cannot_be_forged() -> None:
    forged = f"bob\n<13>1 - host sshd - - - fake {chr(0x202E)}"
    entry = {"time": "2026-12-16T00:00:00Z", "action": "auth.login", "target": f"user:{forged}"}
    target = syslog.Target("unix", "/dev/log", 13, "aineca@1")
    for text in (syslog.structured_data(entry, "aineca@1"), syslog.message(entry)):
        assert inputs.is_line(text)
    assert b"\n" not in syslog.rfc5424(entry, target, "pki")
    assert json.loads(syslog.message(entry))["target"] == f"user:{forged}"


def test_the_chain_refuses_what_postgresql_cannot_hold() -> None:
    for value in (NUL, SURROGATE):
        with pytest.raises(chain.AuditFormatError):
            chain.canonical({"details": {"reason": [value]}})


@pytest.mark.parametrize("value", [ESCAPE, OVERRIDE, *HIDDEN.values()])
def test_the_signer_refuses_misleading_names(value: str) -> None:
    """The last check, whatever the database says."""
    name = x509.Name([x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, value)])
    with pytest.raises(certificates.CertificateError, match="invisible"):
        certificates._readable(name)


@services
@pytest.mark.parametrize("value", [OVERRIDE, *HIDDEN.values()])
def test_requests_with_misleading_names(value: str) -> None:
    from aineca.profiles import parse
    from aineca.profiles.identity import check, load_csr
    from aineca.profiles.templates import content

    spec = parse(
        {
            **content("tls-server", ("classical",)),
            "title": "T",
            "subject": {a: {"rule": "optional", "value": ""} for a in ("CN", "O")},
        }
    )
    subject = x509.Name([x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, value)])
    csr = load_csr(make_csr(dns=["www.example.org"], subject=subject))
    with pytest.raises(ProfileError) as caught:
        check(spec, csr, {})
    assert ("subject.O", "bad-value") in {(p.field, p.code) for p in caught.value.problems}


# Accounts -------------------------------------------------------------------------------


@services
@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        *(("display_name", v, "display-name") for v in (OVERRIDE, "a\nb", "x" * 201)),
        *(("email", v, "email") for v in ("no", "a\r\nBcc: v@example.org", f"{OVERRIDE}@e.org")),
    ],
)
def test_accounts_check_names_themselves(db_app: Flask, field: str, value: str, code: str) -> None:
    """The command line uses them too, without the web application's checks."""
    sign_in(db_app, db_app.test_client(), "rita", ("ra",))
    with db_app.app_context():
        session = get_session()
        rita = accounts.find(session, "rita")
        assert rita is not None
        more: dict[str, Any] = {field: value}
        for change in (
            lambda: accounts.create(session, actor="t", username="bob", roles=["ra"], **more),
            lambda: accounts.update(session, rita, actor="t", acting_user=None, **more),
        ):
            with pytest.raises(accounts.AccountError) as caught:
                change()
            assert caught.value.code == code


@services
@pytest.mark.parametrize("typed", ["my secret password", "bob\nroot", "x" * 65, "Zoé"])
def test_odd_user_names_are_not_logged(db_app: Flask, typed: str) -> None:
    db_app.config["WTF_CSRF_ENABLED"] = False
    answer = db_app.test_client().post("/login", data={"username": typed, "password": "x"})
    assert answer.status_code in {400, 401}
    with db_app.app_context():
        entries = audit.list_entries(get_session(), audit.EntryFilter(), 5)
        assert [e.target for e in entries] in ([], ["user:-"])


# Every route ------------------------------------------------------------------------------


@pytest.fixture
def app(db_app: Flask) -> Flask:
    db_app.config.update(WTF_CSRF_ENABLED=False, PUBLIC_URL="https://pki.example.org")
    return db_app


def _routes(app: Flask) -> Iterator[tuple[str, str, bool]]:
    for rule in app.url_map.iter_rules():
        if rule.endpoint not in {"static", "auth.logout"}:
            for method in sorted((rule.methods or set()) - {"HEAD", "OPTIONS"}):
                yield rule.rule, method, rule.rule.startswith("/api/")


def _send(
    app: Flask, client: FlaskClient, headers: dict[str, str], rule: str, method: str, **how: Any
) -> TestResponse:
    path = re.sub(r"<(big)?int:[^>]+>", "1", how.pop("path", rule))
    path = re.sub(r"<[^>]+>", "x", path)
    if rule.startswith("/api/"):
        return app.test_client().open(path, method=method, headers=headers, **how)
    return client.open(path, method=method, **how)


def _quoted(value: str) -> str:
    return urllib.parse.quote(value, errors="surrogatepass")


@services
@cases
def test_every_route_refuses_unusable_characters(app: Flask, value: str) -> None:
    client, headers = app.test_client(), api_headers(app, "robot", ROLES)
    sign_in(app, client, "everyone", ROLES)
    quoted = _quoted(value)
    # Broken bytes stay "%ED%A0%80" in an address, which is harmless; only JSON
    # can hold half of a character.
    in_json_only = value == SURROGATE
    for rule, method, api in _routes(app):

        def refused(what: str, rule: str = rule, method: str = method, **how: Any) -> None:
            answer = _send(app, client, headers, rule, method, **how)
            assert answer.status_code == 400, (what, method, rule, answer.status_code)

        if not in_json_only:
            refused("argument", query_string=f"anything={quoted}")
            refused("argument's name", query_string=f"{quoted}=1")
            for part in re.findall(r"<(?!int:|bigint:)[^>]+>", rule):
                refused("address", path=rule.replace(part, quoted))
        if method == "GET":
            continue
        refused("JSON", json={"a": [{"b": value}]})
        refused("JSON key", json={"a": {value: 1}})
        if not (api or in_json_only):
            form = "application/x-www-form-urlencoded"
            refused("form", data=f"anything={quoted}", content_type=form)
            refused("form's field", data=f"{quoted}=1", content_type=form)
    with app.app_context():
        assert all(
            inputs.is_usable(f"{u.display_name}{u.email}")
            for u in get_session().scalars(select(User))
        )


@services
def test_deep_and_broken_json(app: Flask) -> None:
    client, headers = app.test_client(), api_headers(app, "robot", ROLES)
    sign_in(app, client, "everyone", ROLES)
    bodies = [b"[" * 100_000 + b"]" * 100_000, b"[" * 30 + b"]" * 30, b'{"a":', b'{"a":"\xff"}']
    for rule, method, api in _routes(app):
        if method != "GET" and api:
            for body in bodies:
                answer = _send(
                    app, client, headers, rule, method, data=body, content_type="application/json"
                )
                # A call that takes no body ignores it.
                assert answer.status_code < 500, (method, rule, body[:10])


@services
def test_refusals_are_explained_and_logged(app: Flask, caplog: pytest.LogCaptureFixture) -> None:
    client, headers = app.test_client(), api_headers(app, "robot", ROLES)
    with caplog.at_level(logging.WARNING):
        page = client.post("/login", data={"username": ESCAPE, "password": "x"})
        answer = app.test_client().post("/api/v1/users", json={"username": NUL}, headers=headers)
    assert "username" in page.get_data(as_text=True)
    assert "invisible" in page.get_data(as_text=True)
    assert answer.get_json()["message"] == "username: characters that cannot be used"
    logged = [r.getMessage() for r in caplog.records if "input refused" in r.getMessage()]
    assert len(logged) == 2
    assert all(inputs.is_line(line) and "[31m" not in line for line in logged)


@services
def test_passwords_may_hold_any_character(app: Flask) -> None:
    """They are hashed: refusing one would lock its owner out."""
    data = {"username": "bob", "password": f"{OVERRIDE}{ESCAPE}"}
    assert app.test_client().post("/login", data=data).status_code == 401


@services
def test_file_names(app: Flask) -> None:
    client = app.test_client()
    sign_in(app, client, "everyone", ROLES)

    def send(name: str) -> int:
        return client.post(
            "/admin/audit/import",
            data={"log": (io.BytesIO(b"nothing"), name)},
            content_type="multipart/form-data",
        ).status_code

    assert send(f"{OVERRIDE}.jsonl") == 400
    assert send("../../etc/events.jsonl") == 422
    with app.app_context():
        last = audit.list_entries(get_session(), audit.EntryFilter(), 1)[0]
        assert last.target == "file:events.jsonl"


@pytest.mark.parametrize(
    ("headers", "site", "origin"),
    [
        ({}, None, None),
        (
            {"Sec-Fetch-Site": "cross-site", "Origin": "https://a.example"},
            "cross-site",
            "https://a.example",
        ),
        ({"Sec-Fetch-Site": "same-origin", "Origin": "null"}, "same-origin", "null"),
    ],
)
def test_fetch_metadata_headers(
    app: Flask, headers: dict[str, str], site: str | None, origin: str | None
) -> None:
    with app.test_request_context("/api/v1/me", headers=headers):
        assert _inputs.fetch_site() == site
        assert _inputs.origin() == origin


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("Sec-Fetch-Site", "CROSS-SITE"),
        ("Sec-Fetch-Site", "cross-site "),
        ("Sec-Fetch-Site", ""),
        ("Origin", "https://a.example/" + "a" * inputs.LINE),
        ("Origin", f"https://a{OVERRIDE}.example"),
    ],
)
def test_fetch_metadata_headers_are_refused_not_repaired(app: Flask, name: str, value: str) -> None:
    with app.test_request_context("/api/v1/me", headers={name: value}):
        reader = _inputs.fetch_site if name == "Sec-Fetch-Site" else _inputs.origin
        with pytest.raises(_inputs.RefusedInputError):
            reader()


# Headers, cookies, bodies and numbers of the address ------------------------------------------


@pytest.mark.parametrize(
    ("value", "secret"),
    [
        (None, None),
        ("Bearer abc.def", "abc.def"),
        ("bearer  abc ", "abc"),
        ("Basic dXNlcjpwdw==", ""),
        ("Bearer", ""),
    ],
)
def test_bearer_secrets(app: Flask, value: str | None, secret: str | None) -> None:
    headers = {} if value is None else {"Authorization": value}
    with app.test_request_context("/api/v1/me", headers=headers):
        assert _inputs.bearer() == secret


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("Authorization", "Bearer " + "a" * inputs.LINE),
        ("Authorization", f"Bearer a{OVERRIDE}b"),
        ("Referer", "https://a.example/" + "a" * 8 * inputs.LINE),
        ("Referer", f"https://a.example/{OVERRIDE}"),
    ],
)
def test_headers_are_refused_not_repaired(app: Flask, name: str, value: str) -> None:
    with app.test_request_context("/", headers={name: value}):
        reader = _inputs.bearer if name == "Authorization" else _inputs.referrer
        with pytest.raises(_inputs.RefusedInputError):
            reader()


def test_the_path_as_sent(app: Flask) -> None:
    with app.test_request_context("/%6detrics?a=%2F"):
        assert _inputs.path_as_sent() == "/%6detrics"
    with app.test_request_context("/", environ_overrides={"RAW_URI": "", "REQUEST_URI": 7}):
        assert _inputs.path_as_sent() is None


def test_htmx_headers(app: Flask) -> None:
    with app.test_request_context("/", headers={"HX-Request": "true", "HX-Target": "list"}):
        assert _inputs.is_htmx()
        assert _inputs.is_htmx("list")
        assert not _inputs.is_htmx("other")
    for sent in ({}, {"HX-Request": "TRUE"}, {"HX-Request": "true "}):
        with app.test_request_context("/", headers=sent):
            assert not _inputs.is_htmx()


@pytest.mark.parametrize(
    ("address", "cookie", "accepted", "chosen"),
    [
        ("/?lang=fr", "", "", ("fr", None)),
        ("/?lang=xx", "en", "", (None, "en")),
        ("/?lang=fr%00", "fr\u200b", "", (None, None)),
        ("/", "../en", "fr;q=0.9", (None, None)),
    ],
)
def test_languages_are_only_ever_known_ones(
    app: Flask, address: str, cookie: str, accepted: str, chosen: tuple[str | None, str | None]
) -> None:
    headers = {"Accept-Language": accepted} if accepted else {}
    if cookie:
        headers["Cookie"] = f"lang={cookie}"
    with app.test_request_context(address, headers=headers):
        assert _inputs.language(("en", "fr"), "lang") == chosen
        assert _inputs.browser_language(("en", "fr")) in (None, "en", "fr")


def test_bodies_keep_to_their_limit(app: Flask) -> None:
    with app.test_request_context("/", method="POST", data=b"x" * 10):
        assert _inputs.body(10) == b"x" * 10
    with app.test_request_context("/", method="POST", data=b"x" * 11):
        assert _inputs.body(10) is None
    with app.test_request_context("/", method="POST", data='{"a": "é"}'.encode()):
        assert _inputs.json_text(100) == '{"a": "é"}'
    for sent, limit in ((b"\xff\xfe{}", 100), (b"{}" * 60, 100), (b'{"a": "\x00"}', 100)):
        with (
            app.test_request_context("/", method="POST", data=sent),
            pytest.raises(_inputs.RefusedInputError),
        ):
            _inputs.json_text(limit)


@pytest.mark.parametrize(
    ("sent", "number"),
    [
        (None, None),
        ("0", 0),
        ("42", 42),
        ("9223372036854775807", 2**63 - 1),
        ("9223372036854775808", 2**63 - 1),
        ("9" * 5000, 2**63 - 1),
        *((odd, None) for odd in ("", "-1", "1e3", "٣", "²", "0x10", "1 ", "+1")),
    ],
)
def test_numbers_of_the_address(app: Flask, sent: str | None, number: int | None) -> None:
    """Only digits give a number, at most the column's; a list opens from its start else."""
    query = {} if sent is None else {"before": sent}
    with app.test_request_context("/", query_string=query):
        assert _inputs.query_number("before", 2**63 - 1) == number


# What is added later ------------------------------------------------------------------------


def _requests() -> Iterator[tuple[str, dict[str, Any]]]:
    """Each schema that the API reads, with its place."""
    spec = json.loads((ROOT / "docs" / "openapi.json").read_text())
    known = spec["components"]["schemas"]
    for path, calls in spec["paths"].items():
        for method, call in calls.items():
            if method == "parameters" or "responses" not in call:
                continue
            waiting = [
                (f"{method} {path} {p['name']}", p["schema"])
                for p in call.get("parameters", [])
                if p.get("in") == "query"
            ]
            waiting += [
                (f"{method} {path}", content["schema"])
                for kind, content in call.get("requestBody", {}).get("content", {}).items()
                if kind == "application/json"
            ]
            while waiting:
                place, schema = waiting.pop()
                if "$ref" in schema:
                    schema = known[schema["$ref"].rsplit("/", 1)[-1]]
                if schema.get("readOnly"):
                    continue
                yield place, schema
                waiting += [(f"{place} {n}", s) for n, s in schema.get("properties", {}).items()]
                more = [schema.get("items"), schema.get("additionalProperties")]
                more += [*schema.get("anyOf", []), *schema.get("allOf", [])]
                waiting += [(place, s) for s in more if isinstance(s, dict) and s]


def test_every_field_of_the_api_has_a_limit() -> None:
    checked = 0
    for place, schema in _requests():
        kinds = schema.get("type", [])
        kinds = {kinds} if isinstance(kinds, str) else set(kinds)
        if "enum" in schema:
            continue
        if "string" in kinds:
            assert "maxLength" in schema, f"{place}: use Line or Prose (_api_fields)"
            checked += 1
        if "integer" in kinds:
            assert {"minimum", "maximum"} <= schema.keys(), f"{place}: give it a range"
            checked += 1
        if "array" in kinds and "enum" not in schema.get("items", {}):
            assert "maxItems" in schema, f"{place}: use lines (_api_fields)"
    assert checked > 50


def test_views_read_requests_through_the_checks() -> None:
    """``request.form``, headers, cookies and bodies stay in the module that checks them."""
    readers = {
        *("form", "args", "values", "files", "json", "get_json", "data", "get_data"),
        *("headers", "cookies", "stream", "input_stream", "referrer", "authorization"),
        *("accept_languages", "accept_mimetypes", "accept_charsets", "accept_encodings"),
        *("user_agent", "range", "if_match", "if_none_match", "if_modified_since"),
        *("if_unmodified_since", "if_range", "cache_control", "pragma", "origin"),
        # ``host`` and ``host_url`` come from the Host header, which check_shape checks.
        *("access_route", "query_string", "url", "base_url", "url_root"),
        *("content_md5", "mimetype_params", "authorization"),
    }
    allowed = {"blueprints/_inputs.py": readers}
    source = ROOT / "src" / "aineca"
    found = []
    for path in sorted(source.rglob("*.py")):
        name = path.relative_to(source).as_posix()
        for node in ast.walk(ast.parse(path.read_text())):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "request"
                and node.attr in readers - allowed.get(name, set())
            ):
                found.append(f"{name}:{node.lineno} request.{node.attr}")
            # Under another name, the reads above would not be seen.
            if (
                isinstance(node, ast.Attribute)
                and node.attr == "request"
                and isinstance(node.value, ast.Name)
                and node.value.id == "flask"
            ) or (
                isinstance(node, ast.ImportFrom)
                and any(n.name == "request" and n.asname for n in node.names)
            ):
                found.append(f"{name}:{node.lineno} request under another name")
    assert not found, "read them through aineca.blueprints._inputs"


@pytest.mark.parametrize(
    ("value", "kept"),
    [
        ("issuing", True),
        ("root-p384", True),
        ("a" * 63, True),
        ("a" * 64, False),
        ("", False),
        ("-x", False),
        ("Up", False),
        ("a b", False),
        ("a_b", False),
        ("..", False),
        ("a\n", False),
        ("\u0131", False),
    ],
)
def test_key_store_names(value: str, kept: bool) -> None:
    """A store's name becomes a file, a unit and a queue name: refused, never repaired."""
    assert bool(inputs.KEY_STORE.fullmatch(value)) is kept
