# SPDX-License-Identifier: GPL-3.0-or-later
"""Lists cost the same number of database statements, however long they are."""

from __future__ import annotations

import collections
import contextlib
import itertools
import re
from collections.abc import Iterator

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import event

from aineca import registration
from aineca.auth import accounts
from aineca.db import get_engine, get_session
from aineca.models.ra import CertificateRequest
from aineca.signer import service
from tests.conftest import api_headers, sign_in
from tests.registration import (
    SignerStore,
    add_profile,
    allow,
    approve,
    attach_everywhere,
    file_request,
    install,
    make_csr,
    rule,
    run_signer,
    signer_store,
)

pytestmark = pytest.mark.services
CSR = make_csr("www.example.org", ["www.example.org"])
_NUMBERS = itertools.count()


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SignerStore]:
    with signer_store(tmp_path_factory.mktemp("signer") / "store") as made:
        yield made


@pytest.fixture
def app(db_app: Flask, keys: SignerStore) -> Iterator[Flask]:
    db_app.config["WTF_CSRF_ENABLED"] = False
    install(db_app, keys)
    add_profile(db_app)
    sign_in(db_app, db_app.test_client(), "sam", ("subscriber",))
    sign_in(db_app, db_app.test_client(), "rita", ("ra",))
    attach_everywhere(db_app, "rita")
    allow(db_app, "sam", ["web"])
    yield db_app
    service.detach()


@contextlib.contextmanager
def _counted(app: Flask) -> Iterator[list[str]]:
    with app.app_context():
        engine = get_engine()
    seen: list[str] = []

    def note(*args: object) -> None:
        # One statement, whatever the ids in its IN (...) list.
        seen.append(
            re.sub(
                r"IN \((?:%\(\w+\)s(?:::\w+)?(?:, )?)+\)",
                "IN (...)",
                " ".join(str(args[2]).split()),
            )
        )

    event.listen(engine, "before_cursor_execute", note)
    try:
        yield seen
    finally:
        event.remove(engine, "before_cursor_execute", note)


def _statements(client: FlaskClient, path: str, headers: dict[str, str]) -> list[str]:
    app = client.application
    with _counted(app) as seen:
        response = client.get(path, headers=headers)
    assert response.status_code == 200, path
    return seen


def _more(app: Flask, count: int) -> None:
    """Subscribers with requests and certificates."""
    with app.app_context():
        session = get_session()
        for _ in range(count):
            name = f"sub{next(_NUMBERS)}"
            accounts.create(session, username=name, roles=["subscriber"], actor="test")
        session.commit()
    numbers = []
    for _ in range(count):
        # Told apart by their comments, so that each one is filed.
        number = file_request(app, "sam", CSR, comment=f"copy {next(_NUMBERS)}")
        assert approve(app, number, "rita")
        numbers.append(number)
    run_signer(app)
    file_request(app, "sam", CSR, comment="waiting")  # one still waiting
    with app.app_context():
        session = get_session()
        for number in numbers:
            found = session.get(CertificateRequest, number)
            assert found is not None
            assert found.certificate is not None
            registration.ask_revocation(
                session, found.certificate, actor="sam", reason="superseded"
            )
        for _ in range(count):
            name = f"ra{next(_NUMBERS)}"
            accounts.create(session, username=name, roles=["ra"], actor="test")
        session.commit()


def test_lists_do_not_grow_with_their_rows(app: Flask) -> None:
    admin, officer = api_headers(app, "ada", ("admin",)), api_headers(app, "ray", ("ra",))
    attach_everywhere(app, "ray")
    sam, rita = app.test_client(), app.test_client()
    sign_in(app, sam, "sam", ("subscriber",))
    sign_in(app, rita, "rita", ("ra",))
    carl = app.test_client()
    sign_in(app, carl, "carl", ("ca", "admin"))
    lists = [
        (app.test_client(), "/api/v1/users", admin),
        (app.test_client(), "/api/v1/officers", api_headers(app, "cid", ("ca",))),
        (app.test_client(), "/api/v1/registration/revocation-requests", officer),
        (carl, "/admin/users/", {}),
        (carl, "/ca/officers/", {}),
        (rita, "/ra/revocations", {}),
        (app.test_client(), "/api/v1/subscribers", officer),
        (app.test_client(), "/api/v1/registration/requests", officer),
        (app.test_client(), "/api/v1/registration/certificates", officer),
        (sam, "/my/", {}),
        (sam, "/my/requests", {}),
        (rita, "/ra/", {}),
        (rita, "/ra/certificates", {}),
        (rita, "/ra/subscribers/", {}),
    ]
    _more(app, 2)
    small = [_statements(client, path, headers) for client, path, headers in lists]
    _more(app, 4)
    large = [_statements(client, path, headers) for client, path, headers in lists]
    grown = {}
    for (_client, path, _headers), few, many in zip(lists, small, large, strict=True):
        if len(many) > len(few):
            extra = collections.Counter(many) - collections.Counter(few)
            grown[path] = (len(few), len(many), [s[:160] for s in extra])
    assert not grown, grown


def test_lists_of_accounts_come_a_page_at_a_time(app: Flask) -> None:
    with app.app_context():
        session = get_session()
        for n in range(55):
            accounts.create(session, username=f"p{n:02d}", roles=["subscriber", "ra"], actor="test")
        session.commit()
    api = app.test_client()
    admin, officer = api_headers(app, "ada", ("admin",)), api_headers(app, "ray", ("ra",))
    attach_everywhere(app, "ray")
    for path, headers in (
        ("/api/v1/users", admin),
        ("/api/v1/subscribers", officer),
        ("/api/v1/officers", api_headers(app, "cid", ("ca",))),
    ):
        first = api.get(path, headers=headers).get_json()
        assert len(first) == 50, path
        names = [u["username"] for u in first]
        assert names == sorted(names)
        rest = api.get(path, headers=headers, query_string={"after": names[-1]}).get_json()
        assert rest
        assert rest[0]["username"] > names[-1]
        assert len(api.get(path, headers=headers, query_string={"limit": 3}).get_json()) == 3
        for odd in ({"limit": 0}, {"limit": 501}, {"after": "x" * 65}):
            assert api.get(path, headers=headers, query_string=odd).status_code == 422, odd
    page = api.get(
        "/api/v1/registration/revocation-requests",
        headers=officer,
        query_string={"after": 5, "limit": 2},
    )
    assert page.status_code == 200
    for path, name, area in (
        ("/admin/users/", "adam", "admin"),
        ("/ra/subscribers/", "ward", "ra"),
    ):
        client = app.test_client()
        sign_in(app, client, name, (area,))
        if area == "ra":
            attach_everywhere(app, name)
        shown = client.get(path).get_data(as_text=True)
        more = re.search(r'href="([^"]*after=[^"]*)"', shown)
        assert more, path
        assert ">p00<" in shown
        assert ">p54<" not in shown
        following = client.get(more.group(1).replace("&amp;", "&")).get_data(as_text=True)
        assert ">p54<" in following
        assert ">p00<" not in following


def test_a_list_says_of_each_subscriber_what_its_own_page_says(app: Flask) -> None:
    """For an officer of some profiles only: in charge, or not, as one by one."""
    add_profile(app, "mail")
    with app.app_context():
        session = get_session()
        for name, roles in (("only", ["subscriber"]), ("both", ["subscriber"])):
            accounts.create(session, username=name, roles=roles, actor="test")
        accounts.create(session, username="also", roles=["subscriber", "ra"], actor="test")
        session.commit()
    allow(app, "only", ["web"])
    allow(app, "both", ["web", "mail"])
    allow(app, "also", ["web"])
    headers = api_headers(app, "wes", ("ra",))
    rule(app, "web", 1, ["wes"])
    api = app.test_client()
    listed = {s["username"]: s for s in api.get("/api/v1/subscribers", headers=headers).get_json()}
    assert {"only", "both", "also"} <= listed.keys()
    for name in ("only", "both", "also", "sam"):
        alone = api.get(f"/api/v1/subscribers/{name}", headers=headers).get_json()
        assert listed[name] == alone, name
    assert [listed[n]["manageable"] for n in ("only", "both", "also")] == [True, False, False]
    assert listed["both"]["profiles"] == ["web"]


def test_revocation_requests_come_a_page_at_a_time(app: Flask) -> None:
    _more(app, 4)
    api, officer = app.test_client(), api_headers(app, "ray", ("ra",))
    attach_everywhere(app, "ray")
    url = "/api/v1/registration/revocation-requests"
    ids = [r["id"] for r in api.get(url, headers=officer).get_json()]
    assert len(ids) == 4
    assert ids == sorted(ids)
    page = api.get(url, headers=officer, query_string={"after": ids[0], "limit": 2}).get_json()
    assert [r["id"] for r in page] == ids[1:3]
