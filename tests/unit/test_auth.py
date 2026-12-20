# SPDX-License-Identifier: GPL-3.0-or-later
"""Signing in, account setup, sessions, roles, tokens, mTLS and WebAuthn."""

from __future__ import annotations

import base64
import contextlib
import datetime
import hashlib
import json
import re
import threading
import time
import urllib.parse
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from flask import Flask
from flask.testing import FlaskClient
from jinja2 import nodes
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import delete, select

from aineca import audit, clitext
from aineca.audit import chain
from aineca.auth import accounts, flows, locks, tokens, totp
from aineca.db import get_session
from aineca.jobs import get_redis
from aineca.models.audit import PersonalValue
from aineca.models.auth import ApiToken, ClientCertificate, SigninFailures, User
from tests.conftest import FakeTlsSocket, api_headers, proof_code, register_certificate, sign_in
from tests.smtp import run_jobs
from tests.webauthn_soft import SoftAuthenticator

pytestmark = pytest.mark.services

PASSWORD = "correct horse battery staple"
ORIGIN = "https://pki.example.org"


@pytest.fixture
def app(db_app: Flask) -> Flask:
    db_app.config.update(WTF_CSRF_ENABLED=False, PUBLIC_URL=ORIGIN)
    return db_app


def _actions(app: Flask) -> list[tuple[str, str, str]]:
    with app.app_context():
        entries = audit.list_entries(get_session(), audit.EntryFilter(), 500)
    return [(e.action, e.outcome, e.actor) for e in reversed(entries)]


def _create(app: Flask, username: str = "max", roles: tuple[str, ...] = ("admin",)) -> str:
    with app.app_context():
        _user, secret = accounts.create(
            get_session(), actor="test", username=username, roles=roles, display_name="Max"
        )
        get_session().commit()
    return secret


def _seed_from(html: str) -> bytes:
    text = re.search(r'<code class="hash">([A-Z2-7 ]+)</code>', html)
    assert text
    raw = text.group(1).replace(" ", "")
    return base64.b32decode(raw + "=" * (-len(raw) % 8))


def _set_up_with_totp(app: Flask, client: FlaskClient, secret: str) -> bytes:
    response = client.post(f"/setup/{secret}", data={"password": PASSWORD, "confirm": PASSWORD})
    assert response.status_code == 302
    seed = _seed_from(client.get(f"/setup/{secret}/factor").get_data(as_text=True))
    response = client.post(
        f"/setup/{secret}/totp", data={"code": totp.code_at(seed, totp.current_step())}
    )
    assert response.location == "/account/"
    return seed


def _next_code(seed: bytes, offset: int = 1) -> str:
    return totp.code_at(seed, totp.current_step() + offset)


def _sign_in(client: FlaskClient, seed: bytes, offset: int = 1, username: str = "max") -> None:
    response = client.post("/login", data={"username": username, "password": PASSWORD})
    assert response.location == "/login/verify"
    response = client.post("/login/verify/totp", data={"code": _next_code(seed, offset)})
    assert response.status_code == 302, response.get_data(as_text=True)


# Setup -------------------------------------------------------------------------------


def test_setup_with_totp_then_sign_in(app: Flask) -> None:
    secret = _create(app)
    client = app.test_client()
    assert client.get(f"/setup/{secret}").status_code == 200
    page = client.get(f"/setup/{secret}/factor")
    assert page.status_code == 403  # the password step comes first
    seed = _set_up_with_totp(app, client, secret)
    assert client.get("/account/").status_code == 200
    # The link works once.
    assert app.test_client().get(f"/setup/{secret}").status_code == 404
    client.post("/logout")
    assert client.get("/account/").status_code == 302
    _sign_in(client, seed)
    users = client.get("/admin/users/")
    assert users.status_code == 200
    assert "client certificate" not in users.get_data(as_text=True)  # never signs in here
    assert [a for a, _o, _u in _actions(app)] == [
        "user.create",
        "auth.setup",
        "auth.logout",
        "auth.login",
    ]


def test_setup_refuses_weak_passwords(app: Flask) -> None:
    secret = _create(app)
    client = app.test_client()
    for password, confirm, message in [
        ("short", "short", "at least 12 characters"),
        (PASSWORD, PASSWORD + "x", "differ"),
        ("max" + " " * 10, "max" + " " * 10, "cannot be the user name"),
    ]:
        response = client.post(f"/setup/{secret}", data={"password": password, "confirm": confirm})
        assert response.status_code == 400
        assert message in response.get_data(as_text=True)


def test_expired_setup_link(app: Flask) -> None:
    secret = _create(app)
    with app.app_context():
        user = accounts.find(get_session(), "max")
        assert user is not None
        user.setup_expires = chain.now() - datetime.timedelta(seconds=1)
        get_session().commit()
    assert app.test_client().get(f"/setup/{secret}").status_code == 404


def test_wrong_totp_code_during_setup(app: Flask) -> None:
    secret = _create(app)
    client = app.test_client()
    client.post(f"/setup/{secret}", data={"password": PASSWORD, "confirm": PASSWORD})
    client.get(f"/setup/{secret}/factor")
    response = client.post(f"/setup/{secret}/totp", data={"code": "000000"})
    assert response.status_code == 400
    with app.app_context():
        user = accounts.find(get_session(), "max")
        assert user is not None
        assert user.totp is None
        assert user.setup_hash is not None


# Signing in ----------------------------------------------------------------------------


@pytest.fixture
def ready(app: Flask) -> bytes:
    """An account "max" (administrator) set up with TOTP; returns its seed."""
    secret = _create(app)
    client = app.test_client()
    return _set_up_with_totp(app, client, secret)


def test_password_alone_opens_nothing(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    client.post("/login", data={"username": "max", "password": PASSWORD})
    assert client.get("/account/").status_code == 302
    assert client.get("/admin/users/").status_code == 302


def test_totp_code_works_once(app: Flask, ready: bytes) -> None:
    # The very same code twice: made again, it could be the next step's.
    code = _next_code(ready, 1)
    for expected in (302, 401):
        client = app.test_client()
        client.post("/login", data={"username": "max", "password": PASSWORD})
        response = client.post("/login/verify/totp", data={"code": code})
        assert response.status_code == expected
    assert "already used" in response.get_data(as_text=True)


HERE, THERE = {"REMOTE_ADDR": "192.0.2.10"}, {"REMOTE_ADDR": "198.51.100.20"}


def _password(client: FlaskClient, password: str = PASSWORD, username: str = "max") -> int:
    response = client.post(
        "/login", data={"username": username, "password": password}, environ_base=HERE
    )
    return response.status_code


def _locked(app: Flask, account: str, address: str) -> bool:
    with app.app_context():
        row = get_session().get(SigninFailures, (account, address))
        return row is not None and locks.is_locked(row)


def test_failures_lock_the_account_from_that_address_only(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    for _ in range(locks.FREE_FAILURES):
        assert _password(client, "wrong password!") == 401
    # Locked here: even the right password gets the answer of a wrong one.
    response = client.post(
        "/login", data={"username": "max", "password": PASSWORD}, environ_base=HERE
    )
    assert response.status_code == 401
    assert "The user name or the password is wrong." in response.get_data(as_text=True)
    with app.app_context():
        entries = audit.list_entries(get_session(), audit.EntryFilter(action="auth.login"), 1)
        assert (entries[0].outcome, entries[0].details["reason"]) == ("failed", "locked")
        assert _locked(app, "max", "192.0.2.10")
    # From elsewhere, the owner still signs in.
    elsewhere = app.test_client()
    response = elsewhere.post(
        "/login", data={"username": "max", "password": PASSWORD}, environ_base=THERE
    )
    assert response.location == "/login/verify"


def test_unknown_names_lock_alike(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    for _ in range(locks.FREE_FAILURES + 1):
        assert _password(client, username="nobody") == 401
    with app.app_context():
        assert _locked(app, "nobody", "192.0.2.10")


def test_three_wrong_second_factors_ask_for_the_password(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    assert _password(client) == 302
    for _ in range(locks.SECOND_FACTOR_TRIES):
        response = client.post("/login/verify/totp", data={"code": "000000"}, environ_base=HERE)
        assert response.status_code == 401
    right = {"code": _next_code(ready, 1)}
    response = client.post("/login/verify/totp", data=right, environ_base=HERE)
    assert response.location == "/login"
    assert _password(client) == 302
    response = client.post("/login/verify/totp", data=right, environ_base=HERE)
    assert response.location == "/account/"


def test_the_second_factor_comes_from_where_the_password_came(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    assert _password(client) == 302
    response = client.post(
        "/login/verify/totp", data={"code": _next_code(ready, 1)}, environ_base=THERE
    )
    assert "Your network address changed" in response.get_data(as_text=True)
    assert client.get("/login/verify", environ_base=HERE).location == "/login"


def test_wrong_second_factors_from_several_addresses_are_told(app: Flask, ready: bytes) -> None:
    for where in (HERE, THERE):
        client = app.test_client()
        client.post("/login", data={"username": "max", "password": PASSWORD}, environ_base=where)
        client.post("/login/verify/totp", data={"code": "000000"}, environ_base=where)
    assert ("auth.login.spread", "failed") in [(a, o) for a, o, _u in _actions(app)]


def test_one_code_sent_at_once_opens_one_session(app: Flask, ready: bytes) -> None:
    """The same code from several sign-ins at the same moment: one wins."""
    clients = [app.test_client() for _ in range(6)]
    for client in clients:
        assert _password(client) == 302
    code, start = _next_code(ready, 1), threading.Barrier(len(clients))
    answers: list[int] = []

    def send(client: FlaskClient) -> None:
        start.wait()
        response = client.post("/login/verify/totp", data={"code": code}, environ_base=HERE)
        answers.append(response.status_code)

    threads = [threading.Thread(target=send, args=(client,)) for client in clients]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    # One opens a session; the others count as wrong, until the pair must give
    # its password again.
    assert sorted(answers).count(302) == 1
    assert len(answers) == len(clients)


def test_failures_sent_at_once_all_count(app: Flask) -> None:
    start, count = threading.Barrier(8), 8

    def fail() -> None:
        start.wait()
        with app.app_context():
            locks.hold(get_session(), "max", "192.0.2.10")
            locks.failed(get_session(), "max", "192.0.2.10")
            get_session().commit()

    threads = [threading.Thread(target=fail) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    with app.app_context():
        row = get_session().get(SigninFailures, ("max", "192.0.2.10"))
        assert row is not None
        assert row.failures == count


def test_wrong_api_tokens_count_and_are_logged_once(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    headers = {"Authorization": "Bearer aineca_not-a-token"}
    for _ in range(3):
        response = client.get("/api/v1/me", headers=headers, environ_base=HERE)
        assert response.status_code == 401
    logged = [a for a, o, _u in _actions(app) if a == "auth.token"]
    assert logged == ["auth.token"]
    # A header that is no token at all is refused and counted alike.
    for odd in ("Bearer " + "a" * 2000, "Bearer a\u202eb"):
        sent = client.get("/api/v1/me", headers={"Authorization": odd}, environ_base=HERE)
        assert sent.status_code == 401
    with app.test_request_context(environ_base=HERE):
        counted = int(get_redis().get(f"aineca:auth:failed:{flows.client_key()}") or 0)
    assert counted == 5
    with app.test_request_context(environ_base=HERE):
        get_redis().set(f"aineca:auth:failed:{flows.client_key()}", flows.ADDRESS_LIMIT)
    assert client.get("/api/v1/me", headers=headers, environ_base=HERE).status_code == 429


def test_unknown_and_disabled_accounts(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    response = client.post("/login", data={"username": "nobody", "password": PASSWORD})
    assert response.status_code == 401
    assert "The user name or the password is wrong." in response.get_data(as_text=True)
    with app.app_context():
        user = accounts.find(get_session(), "max")
        assert user is not None
        user.active = False
        get_session().commit()
    response = client.post("/login", data={"username": "max", "password": PASSWORD})
    assert response.status_code == 401


def test_a_failed_sign_in_keeps_the_user_name(app: Flask) -> None:
    client = app.test_client()
    wrong = client.post("/login", data={"username": "Max", "password": "not it"})
    assert wrong.status_code == 401
    assert 'name="username"' in (page := wrong.get_data(as_text=True))
    assert 'value="max"' in page
    # What cannot be a user name may be a password typed in the wrong field.
    typo = client.post("/login", data={"username": "my secret pass!", "password": "x"})
    assert "my secret pass" not in typo.get_data(as_text=True)


def test_account_without_factor_cannot_sign_in(app: Flask) -> None:
    secret = _create(app)
    # Halfway through: the password chosen, no second factor yet.
    app.test_client().post(f"/setup/{secret}", data={"password": PASSWORD, "confirm": PASSWORD})
    response = app.test_client().post("/login", data={"username": "max", "password": PASSWORD})
    assert response.status_code == 403
    assert "open again the setup link you received" in response.get_data(as_text=True)
    with app.app_context():
        user = accounts.find(get_session(), "max")
        assert user is not None
        user.setup_expires = chain.now()
        get_session().commit()
    response = app.test_client().post("/login", data={"username": "max", "password": PASSWORD})
    assert response.status_code == 403
    assert "its setup link has expired" in response.get_data(as_text=True)


def test_address_is_throttled(app: Flask, ready: bytes) -> None:
    with app.test_request_context(environ_base={"REMOTE_ADDR": "127.0.0.1"}):
        get_redis().set("aineca:auth:failed:127.0.0.1", flows.ADDRESS_LIMIT)
    response = app.test_client().post("/login", data={"username": "max", "password": PASSWORD})
    assert response.status_code == 429


def test_next_after_sign_in(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    login = client.get("/admin/audit/?action=key.").location
    assert login == "/login?next=/admin/audit/?action%3Dkey."
    assert 'value="/admin/audit/?action=key."' in client.get(login).get_data(as_text=True)
    client.post(
        "/login",
        data={"username": "max", "password": PASSWORD, "next": "/admin/audit/?action=key."},
    )
    response = client.post("/login/verify/totp", data={"code": _next_code(ready, 1)})
    assert response.location == "/admin/audit/?action=key."
    # Another site is never a destination.
    other = app.test_client()
    other.post(
        "/login", data={"username": "max", "password": PASSWORD, "next": "https://evil.example/"}
    )
    _forget_last_code(app)
    response = other.post("/login/verify/totp", data={"code": _next_code(ready, 1)})
    assert response.location == "/account/"


# What the pages say when they cannot go on -------------------------------------------


def test_an_ended_session_and_a_missing_role_say_so(app: Flask, ready: bytes) -> None:
    app.config["WTF_CSRF_ENABLED"] = False
    ended = app.test_client().post("/account/tokens", data={"name": "ci", "days": "30"})
    assert ended.status_code == 401
    page = ended.get_data(as_text=True)
    assert "Your session ended, or you are not signed in" in page
    assert 'href="/login"' in page
    sam = app.test_client()
    sign_in(app, sam, "sam", ("subscriber",))
    refused = sam.get("/admin/users/")
    assert refused.status_code == 403
    assert "Your account may not open this page" in refused.get_data(as_text=True)


def test_a_setup_step_that_took_too_long_says_so(app: Flask) -> None:
    secret, client = _create(app), app.test_client()
    client.post(f"/setup/{secret}", data={"password": PASSWORD, "confirm": PASSWORD})
    with client.session_transaction() as cookie:
        kept = dict(cookie["setup"])
        kept["at"] = 0
        cookie["setup"] = kept
    late = client.get(f"/setup/{secret}/factor")
    assert late.status_code == 403
    page = late.get_data(as_text=True)
    assert "Open the setup link again" in page
    assert "Your account may not open this page" not in page


def test_a_sign_in_that_cannot_go_on_says_why(app: Flask, ready: bytes) -> None:
    client = app.test_client()

    def too_slow() -> None:
        assert _password(client) == 302
        with client.session_transaction() as cookie:
            pending = dict(cookie["pending"])
            pending["at"] -= flows.PENDING_SECONDS + 1
            cookie["pending"] = pending

    for send in (
        lambda: client.get("/login/verify", environ_base=HERE),
        lambda: client.post("/login/verify/totp", data={"code": "123456"}, environ_base=HERE),
    ):
        too_slow()
        answer = send()
        assert answer.status_code == 200
        assert "The sign-in took too long" in answer.get_data(as_text=True)
    assert _password(client) == 302
    with app.app_context():
        session = get_session()
        found = accounts.find(session, "max")
        assert found is not None
        found.active = False
        session.commit()
    answer = client.get("/login/verify", environ_base=HERE)
    assert "The sign-in took too long" in answer.get_data(as_text=True)
    with client.session_transaction() as cookie:
        assert "pending" not in cookie
    # An account deleted meanwhile is told the same.
    _set_up_with_totp(app, app.test_client(), _create(app, "ann", ("subscriber",)))
    assert _password(client, username="ann") == 302
    with app.app_context():
        session = get_session()
        found = accounts.find(session, "ann")
        assert found is not None
        # Its personal values go first, as they would with the account's data.
        session.execute(delete(PersonalValue).where(PersonalValue.user_id == found.id))
        session.delete(found)
        session.commit()
    answer = client.get("/login/verify", environ_base=HERE)
    assert "The sign-in took too long" in answer.get_data(as_text=True)


# Sessions ---------------------------------------------------------------------------------


def test_idle_session_ends(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    _sign_in(client, ready)
    with client.session_transaction() as cookie:
        cookie["seen"] = int(time.time()) - app.config["AUTH_IDLE_MINUTES"] * 60 - 1
    response = client.get("/account/")
    assert response.status_code == 302
    page = client.get(response.location).get_data(as_text=True)
    assert "Sign in" in page


def test_password_change_ends_other_sessions(app: Flask, ready: bytes) -> None:
    first, second = app.test_client(), app.test_client()
    _sign_in(first, ready, offset=1)
    sign_in(app, second, "max")
    new = PASSWORD + " again"
    response = first.post(
        "/account/password", data={"current": PASSWORD, "password": new, "confirm": new}
    )
    assert response.status_code == 303
    assert first.get("/account/").status_code == 200
    assert second.get("/account/").status_code == 302


def test_changes_need_a_recent_sign_in(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    _sign_in(client, ready)
    with client.session_transaction() as cookie:
        cookie["auth"] = int(time.time()) - 16 * 60
    response = client.post("/account/tokens", data={"name": "ci", "days": "30", "roles": "admin"})
    assert response.status_code == 403
    assert "sign in again" in response.get_data(as_text=True).lower()
    assert client.post("/account/reauthenticate").location.startswith("/login")


def test_last_factor_cannot_be_removed(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    _sign_in(client, ready)
    response = client.post("/account/totp/remove")
    assert response.status_code == 400
    assert "only one" in response.get_data(as_text=True)


def test_session_cookie_does_not_reach_the_api(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    _sign_in(client, ready)
    response = client.get("/api/v1/me")
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == 'Bearer realm="AINECA"'
    assert response.get_json()["code"] == 401


# Tokens -------------------------------------------------------------------------------------


def test_api_tokens(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    _sign_in(client, ready)
    html = client.post(
        "/account/tokens", data={"name": "backup script", "days": "30", "roles": "admin"}
    ).get_data(as_text=True)
    match = re.search(r"(aineca_[A-Za-z0-9_-]{40,})", html)
    assert match
    headers = {"Authorization": f"Bearer {match.group(1)}"}
    me = client.get("/api/v1/me", headers=headers).get_json()
    assert me["user"]["username"] == "max"
    assert me["via"] == "token"
    with app.app_context():
        token = get_session().scalars(select(ApiToken)).one()
        assert token.last_used is not None
        assert match.group(1).encode() not in token.token_hash
        token_id = token.id
    response = client.post(
        "/api/v1/audit/verifications", headers=headers, content_type="application/json"
    )  # no CSRF needed: no cookie
    assert response.status_code == 202
    run_jobs(app)
    assert ("audit.verify", "done", "max (API token backup script)") in _actions(app)
    assert (
        client.delete(
            f"/api/v1/me/tokens/{token_id}", headers=headers, content_type="application/json"
        ).status_code
        == 204
    )
    assert client.get("/api/v1/me", headers=headers).status_code == 401


def test_expired_and_malformed_tokens(app: Flask) -> None:
    headers = api_headers(app)
    with app.app_context():
        token = get_session().scalars(select(ApiToken)).one()
        token.expires = chain.now() - datetime.timedelta(seconds=1)
        get_session().commit()
    client = app.test_client()
    assert client.get("/api/v1/me", headers=headers).status_code == 401
    assert client.get("/api/v1/me", headers={"Authorization": "Basic eDp5"}).status_code == 401
    assert client.get("/api/v1/health").status_code in {200, 503}


# Roles -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("roles", "allowed", "refused"),
    [
        (
            ("ra",),
            ["/ra/", "/ra/certificates", "/ra/subscribers/", "/ra/subscribers/new"],
            ["/my/", "/ca/", "/admin/", "/admin/audit/", "/admin/users/"],
        ),
        (
            ("subscriber",),
            ["/my/", "/my/requests", "/my/requests/new"],
            ["/ra/", "/ra/certificates", "/ra/subscribers/", "/ca/", "/admin/", "/admin/users/"],
        ),
        (
            ("ca",),
            ["/ca/", "/admin/", "/admin/audit/", "/admin/audit/import"],
            ["/ra/", "/admin/users/"],
        ),
        (
            ("auditor",),
            ["/admin/", "/admin/audit/", "/admin/users/"],
            ["/my/", "/ra/", "/ra/subscribers/", "/ca/", "/admin/audit/import", "/admin/users/new"],
        ),
        (
            ("admin",),
            ["/admin/", "/admin/users/", "/admin/users/new", "/admin/audit/import"],
            ["/my/", "/ra/", "/ra/subscribers/", "/ca/"],
        ),
        ((), ["/account/"], ["/my/", "/ra/", "/ra/subscribers/", "/ca/", "/admin/"]),
    ],
)
def test_roles_open_their_pages(
    app: Flask, roles: tuple[str, ...], allowed: list[str], refused: list[str]
) -> None:
    client = app.test_client()
    sign_in(app, client, "someone", roles)
    for path in allowed:
        assert client.get(path).status_code == 200, path
    for path in refused:
        assert client.get(path).status_code == 403, path


def test_navigation_follows_roles(app: Flask) -> None:
    client = app.test_client()
    sign_in(app, client, "officer", ("ra",))
    html = client.get("/").get_data(as_text=True)
    assert 'href="/ra/"' in html
    assert 'href="/ca/"' not in html
    assert 'href="/admin/"' not in html
    anonymous = app.test_client().get("/").get_data(as_text=True)
    assert 'href="/ra/"' not in anonymous
    assert 'href="/login"' in anonymous


def test_auditor_reads_but_does_not_change(app: Flask) -> None:
    client = app.test_client()
    sign_in(app, client, "auditor", ("auditor",))
    assert client.post("/admin/users/new", data={"username": "x"}).status_code == 403
    assert client.post("/admin/users/auditor", data={"roles": ["admin"]}).status_code == 403
    assert client.post("/admin/audit/verify").status_code == 303
    headers = api_headers(app, "auditor-bot", ("auditor",))
    assert client.get("/api/v1/users", headers=headers).status_code == 200
    assert client.post("/api/v1/users", headers=headers, json={"username": "x"}).status_code == 403
    assert (
        client.post(
            "/api/v1/audit/imports", headers=headers, content_type="multipart/form-data"
        ).status_code
        == 403
    )


def test_every_private_route_refuses_anonymous_requests(app: Flask) -> None:
    from aineca.auth import PUBLIC_BLUEPRINTS

    client = app.test_client()
    checked = 0
    for rule in app.url_map.iter_rules():
        blueprint = rule.endpoint.rpartition(".")[0] if "." in rule.endpoint else ""
        if rule.endpoint == "static" or blueprint in PUBLIC_BLUEPRINTS:
            continue
        path = rule.rule
        for name in rule.arguments:
            path = path.replace(f"<{name}>", "x").replace(f"<int:{name}>", "1")
            path = re.sub(rf"<[a-z]+:{name}>", "1", path)
        for method in sorted((rule.methods or set()) - {"HEAD", "OPTIONS"}):
            response = client.open(path, method=method)
            assert response.status_code in {302, 401}, (method, path, response.status_code)
            checked += 1
    assert checked > 30


# Accounts, for administrators ---------------------------------------------------------------------


def test_admin_creates_and_changes_accounts(app: Flask) -> None:
    client = app.test_client()
    sign_in(app, client, "root", ("admin",))
    response = client.post(
        "/admin/users/new",
        data={"username": "Alice", "display_name": "Alice", "roles": ["ra", "auditor"]},
    )
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert f"{ORIGIN}/setup/" in html
    response = client.post("/admin/users/new", data={"username": "alice", "roles": ["ra"]})
    assert response.status_code == 400
    assert "taken" in response.get_data(as_text=True)
    response = client.post(
        "/admin/users/alice", data={"roles": ["ca"], "active": "1", "display_name": "Alice B."}
    )
    # The CA administrator role waits for a CA administrator's agreement.
    assert response.status_code == 200
    assert "waits for the agreement of a CA administrator" in response.get_data(as_text=True)
    with app.app_context():
        user = accounts.find(get_session(), "alice")
        assert user is not None
        assert user.role_names == set()
        assert user.display_name == "Alice B."
        last = audit.list_entries(get_session(), audit.EntryFilter(action="user.update"), 1)[0]
        assert last.details["roles"] == {"before": ["auditor", "ra"], "after": []}
        assert last.actor == "root"
        proposed = audit.list_entries(get_session(), audit.EntryFilter(action="dual.propose"), 1)
        assert proposed[0].details["kind"] == "user.ca"


def test_account_page_shows_the_chosen_account(app: Flask) -> None:
    # The page header once replaced the page's account with the signed-in one:
    # the forms then changed the administrator's own account.
    client = app.test_client()
    sign_in(app, client, "root", ("admin",))
    _create(app, "alice", ("ra",))
    for html in (
        client.get("/admin/users/alice").get_data(as_text=True),
        client.post("/admin/users/alice", data={"roles": ["bogus"], "active": "1"}).get_data(
            as_text=True
        ),
    ):
        assert re.search(r"<h1>[^<]*alice", html)
        assert 'action="/admin/users/alice"' in html
        assert 'action="/admin/users/alice/reset"' in html
        assert "/admin/users/root" not in html
        assert ">root</a>" in html  # the header still names who is signed in
    html = client.post("/admin/users/alice/reset", data={"confirm": "1"}).get_data(as_text=True)
    assert re.search(r"<h1>[^<]*alice", html)
    assert "/admin/users/root" not in html


def test_auditor_reads_the_chosen_account(app: Flask) -> None:
    client = app.test_client()
    sign_in(app, client, "eve", ("auditor",))
    _create(app, "alice", ("ra",))
    html = client.get("/admin/users/alice").get_data(as_text=True)
    assert re.search(r"<h1>[^<]*alice", html)
    assert "/reset" not in html
    assert client.post("/admin/users/alice/reset", data={"confirm": "1"}).status_code == 403


def test_layout_does_not_replace_page_variables(app: Flask) -> None:
    # A top-level "set" in the layout is visible in every page's blocks.
    source = app.jinja_env.loader.get_source(app.jinja_env, "base.html")[0]  # type: ignore[union-attr]
    assert not list(app.jinja_env.parse(source).find_all(nodes.Assign))


def test_administrators_cannot_lock_themselves_out(app: Flask) -> None:
    client = app.test_client()
    sign_in(app, client, "root", ("admin",))
    response = client.post("/admin/users/root", data={"roles": ["auditor"], "active": "1"})
    assert response.status_code == 400
    assert "change your own roles" in response.get_data(as_text=True)
    response = client.post("/admin/users/root", data={"roles": ["admin"]})
    assert response.status_code == 400
    with app.app_context():
        root = accounts.find(get_session(), "root")
        assert root is not None
        with pytest.raises(accounts.AccountError, match="last active administrator"):
            accounts.update(get_session(), root, actor="cli", acting_user=None, active=False)


@pytest.mark.parametrize(
    "changes",
    [
        ({"active": False}, {"active": False}),
        ({"roles": []}, {"roles": []}),
        ({"roles": []}, {"active": False}),
    ],
    ids=["disabled", "demoted", "both"],
)
def test_two_administrators_removed_at_once_leave_one(
    app: Flask, monkeypatch: pytest.MonkeyPatch, changes: tuple[dict[str, Any], ...]
) -> None:
    for name in ("ada", "bea"):
        sign_in(app, app.test_client(), name, ("admin",))
    counted = threading.Barrier(2)
    count = accounts._active_admins

    def count_then_wait(session: Any) -> int:
        found = count(session)
        # Both count before either commits, unless the first holds the rows.
        with contextlib.suppress(threading.BrokenBarrierError):
            counted.wait(2)
        return found

    monkeypatch.setattr(accounts, "_active_admins", count_then_wait)
    refused: list[str] = []

    def remove(name: str, change: dict[str, Any]) -> None:
        with app.app_context():
            session = get_session()
            user = accounts.find(session, name)
            assert user is not None
            try:
                accounts.update(session, user, actor="test", acting_user=None, **change)
                session.commit()
            except accounts.AccountError as exc:
                session.rollback()
                refused.append(exc.code)

    threads = [
        threading.Thread(target=remove, args=pair)
        for pair in zip(("ada", "bea"), changes, strict=True)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert refused == ["last-admin"]
    with app.app_context():
        assert accounts._active_admins(get_session()) == 1


def test_a_name_taken_meanwhile_is_told_as_taken(
    app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = app.test_client()
    sign_in(app, client, "root", ("admin",))
    sign_in(app, app.test_client(), "alice", ("ra",))
    # As if another administrator created "alice" between the check and the write.
    find = accounts.find
    monkeypatch.setattr(
        accounts, "find", lambda session, name: None if name == "alice" else find(session, name)
    )
    response = client.post("/admin/users/new", data={"username": "alice", "roles": ["ra"]})
    assert response.status_code == 400
    assert "taken" in response.get_data(as_text=True)


def test_an_error_page_after_a_failed_statement(
    app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The transaction is undone first, so the page can read the account."""
    client = app.test_client()
    sign_in(app, client, "root", ("admin",))
    monkeypatch.setitem(app.config, "PROPAGATE_EXCEPTIONS", False)

    def broken(session: Any, **_: Any) -> None:
        # A row refused while flushing leaves the session to be rolled back.
        session.add(User(username="root", display_name="", email="", password_hash=""))
        session.flush()

    monkeypatch.setattr(accounts, "create", broken)
    response = client.post("/admin/users/new", data={"username": "zed", "roles": ["ra"]})
    assert response.status_code == 500
    assert "/logout" in response.get_data(as_text=True)  # the page knows who is signed in


def test_reset_removes_every_credential_and_ends_sessions(app: Flask, ready: bytes) -> None:
    owner = app.test_client()
    _sign_in(owner, ready)
    html = owner.post(
        "/account/tokens", data={"name": "script", "days": "30", "roles": "admin"}
    ).get_data(as_text=True)
    token = re.search(r"(aineca_[A-Za-z0-9_-]{40,})", html)
    assert token
    admin = app.test_client()
    sign_in(app, admin, "root", ("admin",))
    html = admin.post("/admin/users/max/reset", data={"confirm": "1"}).get_data(as_text=True)
    link = re.search(rf"{re.escape(ORIGIN)}(/setup/[A-Za-z0-9_-]+)", html)
    assert link
    assert owner.get("/account/").status_code == 302
    response = app.test_client().post("/login", data={"username": "max", "password": PASSWORD})
    assert response.status_code == 401  # the password is gone too
    assert app.test_client().get(link.group(1)).status_code == 200
    bearer = {"Authorization": f"Bearer {token.group(1)}"}
    assert app.test_client().get("/api/v1/me", headers=bearer).status_code == 401


def test_users_api(app: Flask) -> None:
    headers = api_headers(app, "root", ("admin",))
    client = app.test_client()
    response = client.post(
        "/api/v1/users", headers=headers, json={"username": "bob", "roles": ["ra"]}
    )
    assert response.status_code == 201
    assert response.get_json()["setup_link"].startswith(f"{ORIGIN}/setup/")
    assert (
        client.post("/api/v1/users", headers=headers, json={"username": "bob"}).status_code == 409
    )
    response = client.post(
        "/api/v1/users", headers=headers, json={"username": "b", "roles": ["god"]}
    )
    assert response.status_code == 422
    response = client.patch("/api/v1/users/bob", headers=headers, json={"roles": ["ra", "ca"]})
    # The CA administrator role waits for a CA administrator's agreement.
    assert response.status_code == 202
    assert response.get_json()["roles"] == ["ra"]
    assert [a["kind"] for a in response.get_json()["awaiting"]] == ["user.ca"]
    assert client.get("/api/v1/users/nobody", headers=headers).status_code == 404
    response = client.post(
        "/api/v1/users/bob/reset", headers=headers, content_type="application/json"
    )
    assert response.status_code == 200
    names = [u["username"] for u in client.get("/api/v1/users", headers=headers).get_json()]
    assert names == ["bob", "root"]


def test_cli(app: Flask, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = app.test_cli_runner()
    result = runner.invoke(args=["user", "create", "first", "--role", "admin"])
    assert result.exit_code == 0
    assert f"{ORIGIN}/setup/" in result.output
    assert "first\tadmin\tactive, waiting for setup" in runner.invoke(args=["user", "list"]).output
    result = runner.invoke(args=["user", "update", "first", "--disable"])
    assert result.exit_code == 1
    assert "last active administrator" in result.output
    result = runner.invoke(args=["user", "create", "Bad Name"])
    assert result.exit_code == 1
    assert runner.invoke(args=["user", "reset", "first"]).exit_code == 0
    assert runner.invoke(args=["user", "reset", "nobody"]).exit_code == 1
    monkeypatch.setenv("LANGUAGE", "fr")
    clitext.setup()
    result = runner.invoke(args=["user", "reset", "nobody"])
    assert "aucun compte nobody" in result.output
    assert ("user.create", "done") in [(a, o) for a, o, _u in _actions(app)]


# Client certificates (mTLS) -----------------------------------------------------------------------


def _forget_last_code(app: Flask) -> None:
    """Let the current TOTP code be used again (two sign-ins in one test)."""
    with app.app_context():
        user = accounts.find(get_session(), "max")
        assert user is not None
        assert user.totp is not None
        user.totp.last_step = 0
        get_session().commit()


def _certificate() -> tuple[bytes, bytes, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "max")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA384())
    )
    return (
        cert.public_bytes(serialization.Encoding.DER),
        cert.public_bytes(serialization.Encoding.PEM),
        key,
    )


def test_a_page_of_another_site_cannot_write_with_a_certificate(app: Flask, ready: bytes) -> None:
    """A browser presents its client certificate by itself: whatever page asks."""
    app.config.update(MTLS_BIND="[::]:8443", PUBLIC_URL="https://pki.example.org")
    der, pem, key = _certificate()
    on_mtls = {"gunicorn.socket": FakeTlsSocket(der)}
    owner = app.test_client()
    _sign_in(owner, ready)
    assert register_certificate(owner, pem, key).status_code == 303
    api = app.test_client()
    json = "application/json"
    calls = [
        ("post", "/api/v1/audit/verifications"),
        ("post", "/api/v1/certificate-registrations"),
        ("delete", "/api/v1/me/tokens/999"),
        ("patch", "/api/v1/users/nobody"),
    ]
    for headers in (
        {"Sec-Fetch-Site": "cross-site"},
        {"Origin": "https://evil.example"},
        # The portal's address is not the listener's: no page of AINECA writes there.
        {"Origin": "https://pki.example.org"},
    ):
        for method, path in calls:
            response = getattr(api, method)(
                path, environ_base=on_mtls, headers=headers, content_type=json
            )
            assert response.status_code == 403, (headers, method)
    for method, path in calls:
        bare = getattr(api, method)(path, environ_base=on_mtls)
        assert bare.status_code == 415, method
    own = {"Origin": "https://localhost", "Sec-Fetch-Site": "same-origin"}
    response = api.post(calls[0][1], environ_base=on_mtls, headers=own, content_type=json)
    assert response.status_code == 202


def test_client_certificate_on_the_mtls_listener(app: Flask, ready: bytes) -> None:
    app.config["MTLS_BIND"] = "[::]:8443"
    der, pem, _key = _certificate()
    on_mtls = {"gunicorn.socket": FakeTlsSocket(der)}
    api = app.test_client()
    # Not registered yet: refused.
    assert api.get("/api/v1/me", environ_base=on_mtls).status_code == 401
    owner = app.test_client()
    _sign_in(owner, ready)
    assert "Client certificates" in owner.get("/account/").get_data(as_text=True)
    # Registered over the listener itself: the handshake proves the key.
    code = proof_code(owner)
    registration = {"code": code}
    response = api.post(
        "/api/v1/certificate-registrations", environ_base=on_mtls, json=registration
    )
    assert response.status_code == 201
    assert response.get_json()["username"] == "max"
    # Once only, and never off the listener.
    again = api.post("/api/v1/certificate-registrations", environ_base=on_mtls, json=registration)
    assert again.status_code == 409
    off = api.post("/api/v1/certificate-registrations", json={"code": proof_code(owner)})
    assert off.status_code == 404
    me = api.get("/api/v1/me", environ_base=on_mtls).get_json()
    assert me["via"] == "certificate"
    assert (
        api.post(
            "/api/v1/audit/verifications", environ_base=on_mtls, content_type="application/json"
        ).status_code
        == 202
    )
    run_jobs(app)
    assert ("audit.verify", "done", "max (client certificate)") in _actions(app)
    # The protocols are served there too.
    assert api.get("/protocols/", environ_base=on_mtls).status_code == 200
    # No web page is, signed in or not, nor health or metrics.
    for path in ["/", "/login", "/account/", "/admin/users/", "/healthz", "/metrics"]:
        assert owner.get(path, environ_base=on_mtls).status_code == 404, path
    assert api.get("/static/css/aineca.css", environ_base=on_mtls).status_code == 404
    # Elsewhere the certificate does not exist, and no header can stand for it.
    pem_header = urllib.parse.quote(pem.decode())
    for header in ("X-Client-Cert", "X-SSL-Client-Cert", "SSL-Client-Cert"):
        response = app.test_client().get("/api/v1/me", headers={header: pem_header})
        assert response.status_code == 401
    # The web sign-in has no certificate path.
    assert "certificate" not in app.test_client().get("/login").get_data(as_text=True).lower()


def test_tokens_work_on_the_mtls_listener(app: Flask) -> None:
    headers = api_headers(app, "robot", ("auditor",))
    response = app.test_client().get(
        "/api/v1/me", headers=headers, environ_base={"gunicorn.socket": FakeTlsSocket()}
    )
    assert response.get_json()["via"] == "token"


# WebAuthn -----------------------------------------------------------------------------------


def test_setup_and_sign_in_with_a_security_key(app: Flask) -> None:
    secret = _create(app)
    client = app.test_client()
    client.post(f"/setup/{secret}", data={"password": PASSWORD, "confirm": PASSWORD})
    key = SoftAuthenticator("pki.example.org", ORIGIN)
    options = client.post(f"/setup/{secret}/webauthn/options").get_data(as_text=True)
    response = client.post(
        f"/setup/{secret}/webauthn?name=YubiKey",
        data=key.create(options),
        content_type="application/json",
    )
    assert response.get_json() == {"redirect": "/account/"}
    client.post("/logout")
    client.post("/login", data={"username": "max", "password": PASSWORD})
    options = client.post("/login/verify/webauthn/options").get_data(as_text=True)
    response = client.post(
        "/login/verify/webauthn", data=key.get(options), content_type="application/json"
    )
    assert response.get_json() == {"redirect": "/account/"}
    with app.app_context():
        user = accounts.find(get_session(), "max")
        assert user is not None
        assert [(c.name, c.sign_count) for c in user.webauthn] == [("YubiKey", 1)]
    assert ("auth.login", "done", "max") in _actions(app)


def test_security_key_from_another_origin_is_refused(app: Flask) -> None:
    secret = _create(app)
    client = app.test_client()
    client.post(f"/setup/{secret}", data={"password": PASSWORD, "confirm": PASSWORD})
    key = SoftAuthenticator("pki.example.org", ORIGIN)
    options = client.post(f"/setup/{secret}/webauthn/options").get_data(as_text=True)
    client.post(
        f"/setup/{secret}/webauthn", data=key.create(options), content_type="application/json"
    )
    client.post("/logout")
    client.post("/login", data={"username": "max", "password": PASSWORD})
    options = client.post("/login/verify/webauthn/options").get_data(as_text=True)
    phished = key.get(options, origin="https://pki.example.org.evil.example")
    response = client.post("/login/verify/webauthn", data=phished, content_type="application/json")
    assert response.status_code == 401
    # The challenge is used once: replaying a good answer fails too.
    options = client.post("/login/verify/webauthn/options").get_data(as_text=True)
    good = key.get(options)
    assert (
        client.post(
            "/login/verify/webauthn", data=good, content_type="application/json"
        ).status_code
        == 200
    )
    again = app.test_client()
    again.post("/login", data={"username": "max", "password": PASSWORD})
    assert (
        again.post("/login/verify/webauthn", data=good, content_type="application/json").status_code
        == 400
    )


def test_webauthn_is_off_without_public_url(app: Flask, ready: bytes) -> None:
    app.config["PUBLIC_URL"] = ""
    client = app.test_client()
    client.post("/login", data={"username": "max", "password": PASSWORD})
    assert "security key" not in client.get("/login/verify").get_data(as_text=True).lower()
    assert client.post("/login/verify/webauthn/options").status_code == 400


def test_user_model_has_no_clear_secrets(app: Flask, ready: bytes) -> None:
    with app.app_context():
        user = get_session().scalars(select(User)).one()
        assert user.password_hash.startswith("$argon2id$")
        assert user.totp is not None
        assert ready not in user.totp.secret


def test_public_name_never_comes_from_the_request(app: Flask) -> None:
    """Setup links and WebAuthn use PUBLIC_URL, whatever Host says."""
    forged = {"base_url": "https://evil.example", "headers": {"X-Forwarded-Host": "evil.example"}}
    admin = app.test_client()
    sign_in(app, admin, "root", ("admin",))
    with admin.session_transaction() as cookie:
        state = dict(cookie)
    with admin.session_transaction(base_url="https://evil.example") as cookie:
        cookie.update(state)
    html = admin.post(
        "/admin/users/new", data={"username": "max", "roles": ["ra"]}, **forged
    ).get_data(as_text=True)
    link = re.search(r"https?://[^\s\"<]+/setup/([A-Za-z0-9_-]+)", html)
    assert link
    assert link.group(0).startswith(f"{ORIGIN}/setup/")
    assert "evil.example" not in html
    secret = link.group(1)
    client = app.test_client()
    client.post(f"/setup/{secret}", data={"password": PASSWORD, "confirm": PASSWORD}, **forged)
    options = client.post(f"/setup/{secret}/webauthn/options", **forged).get_data(as_text=True)
    assert json.loads(options)["rp"]["id"] == "pki.example.org"
    key = SoftAuthenticator("pki.example.org", ORIGIN)
    # An answer made for the forged origin is refused...
    refused = client.post(
        f"/setup/{secret}/webauthn",
        data=key.create(options, origin="https://evil.example"),
        content_type="application/json",
        **forged,
    )
    assert refused.status_code == 400
    # ... and one made for the configured origin is accepted, on any Host.
    options = client.post(f"/setup/{secret}/webauthn/options", **forged).get_data(as_text=True)
    accepted = client.post(
        f"/setup/{secret}/webauthn",
        data=key.create(options),
        content_type="application/json",
        **forged,
    )
    assert accepted.status_code == 200


def test_setup_link_without_public_url_is_a_path(app: Flask) -> None:
    app.config["PUBLIC_URL"] = ""
    headers = api_headers(app, "root", ("admin",))
    response = app.test_client().post(
        "/api/v1/users",
        headers={**headers, "Host": "evil.example"},
        json={"username": "bob", "roles": ["ra"]},
    )
    assert response.get_json()["setup_link"].startswith("/setup/")


def _webauthn_account(app: Flask) -> tuple[FlaskClient, SoftAuthenticator]:
    secret = _create(app)
    client = app.test_client()
    client.post(f"/setup/{secret}", data={"password": PASSWORD, "confirm": PASSWORD})
    key = SoftAuthenticator("pki.example.org", ORIGIN)
    options = client.post(f"/setup/{secret}/webauthn/options").get_data(as_text=True)
    client.post(
        f"/setup/{secret}/webauthn", data=key.create(options), content_type="application/json"
    )
    client.post("/logout")
    return client, key


def test_one_security_key_answer_opens_one_session(app: Flask) -> None:
    client, key = _webauthn_account(app)
    client.post("/login", data={"username": "max", "password": PASSWORD})
    options = client.post("/login/verify/webauthn/options").get_data(as_text=True)
    answer = key.get(options)
    name = app.config["SESSION_COOKIE_NAME"]
    cookie = client.get_cookie(name)
    assert cookie is not None
    copy = app.test_client()
    copy.set_cookie(name, cookie.value)
    sent = {"data": answer, "content_type": "application/json"}
    assert client.post("/login/verify/webauthn", **sent).status_code == 200
    # The same cookie and answer again: the challenge was taken on the server.
    assert copy.post("/login/verify/webauthn", **sent).status_code == 400


def test_wrong_second_factors_lock_the_account_from_everywhere(app: Flask, ready: bytes) -> None:
    tried = 0
    for n in range(1, 10):
        where = {"REMOTE_ADDR": f"203.0.113.{n}"}
        client = app.test_client()
        client.post("/login", data={"username": "max", "password": PASSWORD}, environ_base=where)
        for _ in range(locks.SECOND_FACTOR_TRIES):
            client.post("/login/verify/totp", data={"code": "000000"}, environ_base=where)
            tried += 1
        if tried > locks.FREE_SECOND_FACTOR_FAILURES:
            break
    owner = app.test_client()
    assert _password(owner) == 302
    response = owner.post("/login/verify/totp", data={"code": _next_code(ready)}, environ_base=HERE)
    assert "Too many wrong second factors" in response.get_data(as_text=True)
    assert owner.get("/account/").status_code == 302
    spread = [a for a, _o, _u in _actions(app) if a == "auth.login.spread"]
    assert spread == ["auth.login.spread"]  # once per window


def test_wrong_answers_sent_at_once_stop_at_three(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    assert _password(client) == 302
    name = app.config["SESSION_COOKIE_NAME"]
    cookie = client.get_cookie(name)
    assert cookie is not None
    copies = []
    for _ in range(8):
        copy = app.test_client()
        copy.set_cookie(name, cookie.value)
        copies.append(copy)
    start = threading.Barrier(len(copies))

    def send(copy: FlaskClient) -> None:
        start.wait(30)
        copy.post("/login/verify/totp", data={"code": "000000"}, environ_base=HERE)

    threads = [threading.Thread(target=send, args=(copy,)) for copy in copies]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    with app.app_context():
        row = get_session().get(SigninFailures, ("max", "192.0.2.10"))
        assert row is not None
        assert row.second_failures == locks.SECOND_FACTOR_TRIES
    # A copy of the cookie from before gets no more tries either.
    late = app.test_client()
    late.set_cookie(name, cookie.value)
    response = late.post("/login/verify/totp", data={"code": _next_code(ready)}, environ_base=HERE)
    assert "Give your password again" in response.get_data(as_text=True)


def test_a_running_lock_is_not_made_longer(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    for _ in range(locks.FREE_FAILURES):
        _password(client, "wrong password!")
    with app.app_context():
        row = get_session().get(SigninFailures, ("max", "192.0.2.10"))
        assert row is not None
        until = row.locked_until
    for _ in range(3):
        _password(client)
    with app.app_context():
        row = get_session().get(SigninFailures, ("max", "192.0.2.10"))
        assert row is not None
        assert (row.locked_until, row.failures) == (until, locks.FREE_FAILURES + 3)


def test_a_reset_forgets_the_locks(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    for _ in range(locks.FREE_FAILURES):
        _password(client, "wrong password!")
    with app.app_context():
        user = accounts.find(get_session(), "max")
        assert user is not None
        accounts.reset(get_session(), user, actor="test")
        get_session().commit()
    assert not _locked(app, "max", "192.0.2.10")


def test_a_right_token_works_from_a_blocked_address(app: Flask, ready: bytes) -> None:
    with app.app_context():
        user = accounts.find(get_session(), "max")
        assert user is not None
        _token, secret = tokens.create(get_session(), user, "script", 1, user.role_names)
        get_session().commit()
    with app.test_request_context(environ_base=HERE):
        get_redis().set(f"aineca:auth:failed:{flows.client_key()}", flows.ADDRESS_LIMIT)
    client = app.test_client()
    right = {"Authorization": f"Bearer {secret}"}
    assert client.get("/api/v1/me", headers=right, environ_base=HERE).status_code == 200
    wrong = {"Authorization": "Bearer aineca_not-a-token"}
    assert client.get("/api/v1/me", headers=wrong, environ_base=HERE).status_code == 429


def test_wrong_tokens_are_not_logged_when_valkey_cannot_tell(
    app: Flask, ready: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Down:
        def __getattr__(self, _name: str) -> Any:
            def fail(*_a: object, **_k: object) -> None:
                raise RedisConnectionError("down")

            return fail

    monkeypatch.setattr(flows, "get_redis", Down)
    client = app.test_client()
    for _ in range(5):
        response = client.get(
            "/api/v1/me", headers={"Authorization": "Bearer aineca_x"}, environ_base=HERE
        )
        assert response.status_code == 401
    assert "auth.token" not in [a for a, _o, _u in _actions(app)]


# Each protection on its own: the others do not stand in for it ---------------------------


def test_thirty_failures_from_one_address_slow_it_down(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    # Thirty names, so that no name and address pair is locked first.
    for n in range(30):
        assert _password(client, "wrong", username=f"nobody{n}") == 401
    assert _password(client) == 429
    other = app.test_client()
    assert (
        other.post(
            "/login", data={"username": "max", "password": PASSWORD}, environ_base=THERE
        ).status_code
        == 302
    )


def test_a_session_ends_after_its_longest_time_however_active(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    _sign_in(client, ready)
    assert client.get("/account/").status_code == 200
    with client.session_transaction() as cookie:
        cookie["auth"] = int(time.time()) - app.config["AUTH_SESSION_HOURS"] * 3600 - 1
        cookie["seen"] = int(time.time())  # active a moment ago
    assert client.get("/account/").status_code == 302


def test_locks_grow_longer(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    for _ in range(locks.FREE_FAILURES):
        _password(client, "wrong")

    def lock() -> SigninFailures:
        return (
            get_session()
            .scalars(
                select(SigninFailures).where(
                    SigninFailures.account == "max", SigninFailures.address != locks.EVERYWHERE
                )
            )
            .one()
        )

    with app.app_context():
        session = get_session()
        first = lock()
        assert first.locked_until is not None
        assert first.locked_until - chain.now() <= datetime.timedelta(seconds=61)
        first.locked_until = chain.now() - datetime.timedelta(seconds=1)  # it ran out
        session.commit()
    _password(client, "wrong")
    with app.app_context():
        until = lock().locked_until
        assert until is not None
    # The next lock is twice as long: two minutes, not one, and not more.
    assert datetime.timedelta(seconds=90) < until - chain.now() <= datetime.timedelta(seconds=121)


def _set_active(app: Flask, username: str, active: bool) -> None:
    with app.app_context():
        session = get_session()
        found = accounts.find(session, username)
        assert found is not None
        accounts.update(session, found, actor="tests", acting_user=None, active=active)
        session.commit()


def _give_certificate(app: Flask, username: str, der: bytes) -> None:
    """Register a client certificate for an account, as a proof would."""
    found = x509.load_der_x509_certificate(der)
    with app.app_context():
        session = get_session()
        user = accounts.find(session, username)
        assert user is not None
        session.add(
            ClientCertificate(
                user_id=user.id,
                fingerprint=hashlib.sha256(der).digest(),
                subject=found.subject.rfc4514_string(),
                issuer=found.issuer.rfc4514_string(),
                not_after=found.not_valid_after_utc,
            )
        )
        session.commit()


def test_a_disabled_account_opens_nothing(app: Flask, ready: bytes) -> None:
    app.config["MTLS_BIND"] = "[::]:8443"
    der, _pem, _key = _certificate()
    headers = api_headers(app, "robot", ("ra",))
    secret = _create(app, "newbie", ("subscriber",))
    _give_certificate(app, "robot", der)
    api, on_mtls = app.test_client(), {"gunicorn.socket": FakeTlsSocket(der)}
    assert api.get("/api/v1/me", headers=headers).status_code == 200
    assert api.get("/api/v1/me", environ_base=on_mtls).status_code == 200
    assert api.get(f"/setup/{secret}").status_code == 200
    _set_active(app, "robot", False)
    _set_active(app, "newbie", False)
    assert api.get("/api/v1/me", headers=headers).status_code == 401
    assert api.get("/api/v1/me", environ_base=on_mtls).status_code == 401
    assert api.get(f"/setup/{secret}").status_code == 404


def test_disabling_ends_the_sessions_for_good(app: Flask, ready: bytes) -> None:
    client = app.test_client()
    sign_in(app, client, "ann", ("subscriber",))
    assert client.get("/account/").status_code == 200
    _set_active(app, "ann", False)
    _set_active(app, "ann", True)
    # Enabled again, the account opens only new sessions.
    assert client.get("/account/").status_code == 302


def test_a_reset_removes_the_client_certificates(app: Flask, ready: bytes) -> None:
    der, _pem, _key = _certificate()
    _give_certificate(app, "max", der)
    with app.app_context():
        session = get_session()
        found = accounts.find(session, "max")
        assert found is not None
        assert session.scalars(select(ClientCertificate)).all() != []
        accounts.reset(session, found, actor="tests")
        session.commit()
        assert session.scalars(select(ClientCertificate)).all() == []


class _ValkeyDown:
    def __getattr__(self, _name: str) -> Any:
        def fail(*_a: object, **_k: object) -> None:
            raise RedisConnectionError("down")

        return fail


def test_failures_from_an_address_count_while_valkey_is_down(
    app: Flask, ready: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(flows, "get_redis", _ValkeyDown)
    client = app.test_client()
    for n in range(flows.ADDRESS_LIMIT):
        data = {"username": f"nobody{n}", "password": "wrong"}
        assert client.post("/login", data=data, environ_base=HERE).status_code != 429
    data = {"username": "max", "password": PASSWORD}
    assert client.post("/login", data=data, environ_base=HERE).status_code == 429
    assert client.post("/login", data=data, environ_base=THERE).status_code != 429


@pytest.mark.parametrize("target", ["progress", "audit-verification", "mail-trial"])
def test_a_page_asking_again_by_itself_keeps_no_session_open(
    app: Flask, ready: bytes, target: str
) -> None:
    client = app.test_client()
    _sign_in(client, ready)
    with client.session_transaction() as kept:
        kept["seen"] = int(time.time()) - 600
    polled = {"HX-Request": "true", "HX-Target": target}
    assert client.get("/account/", headers=polled).status_code == 200
    with client.session_transaction() as kept:
        assert int(time.time()) - kept["seen"] >= 600
    assert client.get("/account/").status_code == 200
    with client.session_transaction() as kept:
        assert int(time.time()) - kept["seen"] < 60


def test_local_counts_end_with_their_window(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [1000.0]
    monkeypatch.setattr(flows.time, "monotonic", lambda: clock[0])
    counts = flows._LocalCounts()
    for _ in range(3):
        counts.add("a")
    assert counts.count("a") == 3
    assert counts.count("b") == 0
    clock[0] += flows.ADDRESS_WINDOW + 1
    assert counts.count("a") == 0
    counts.add("a")
    assert counts.count("a") == 1


def test_a_new_secret_key_tells_why_codes_fail(app: Flask, ready: bytes) -> None:
    app.config["SECRET_KEY"] = "another-test-secret-of-at-least-32-bytes"
    client = app.test_client()
    client.post("/login", data={"username": "max", "password": PASSWORD})
    response = client.post("/login/verify/totp", data={"code": _next_code(ready, 1)})
    assert response.status_code == 409
    page = response.get_data(as_text=True)
    assert "ask an administrator to reset" in page
    assert 'name="code"' not in page
    with app.app_context():
        entry = audit.list_entries(get_session(), audit.EntryFilter(action="auth.login"), 1)[0]
    assert (entry.outcome, entry.details["step"]) == ("failed", "totp")
