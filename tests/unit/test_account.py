# SPDX-License-Identifier: GPL-3.0-or-later
"""What people change on their own account page, checked by signing in after."""

from __future__ import annotations

import base64
import datetime
import re
import time
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select, update
from werkzeug.test import TestResponse

from aineca import audit
from aineca.audit import chain, personal
from aineca.auth import accounts, flows, locks, start_session, totp
from aineca.db import get_session
from aineca.models.auth import (
    ApiToken,
    ClientCertificate,
    TotpSecret,
    User,
    WebAuthnCredential,
    WebSession,
)
from tests.conftest import FakeTlsSocket, done_code, register_certificate, sign_in
from tests.pki import make_ca
from tests.webauthn_soft import SoftAuthenticator

pytestmark = pytest.mark.services

PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "another horse battery staple"
ORIGIN = "https://pki.example.org"


@pytest.fixture
def app(db_app: Flask) -> Flask:
    db_app.config.update(WTF_CSRF_ENABLED=False, PUBLIC_URL=ORIGIN)
    return db_app


@pytest.fixture
def seed(app: Flask) -> bytes:
    """The seed of "max", an account with a password and an authenticator app."""
    sign_in(app, app.test_client(), "max", ("auditor",))
    seed = totp.new_seed()
    with app.app_context():
        user = _user(app)
        accounts.set_password(user, PASSWORD)
        sealed = totp.seal(seed, app.config["SECRET_KEY"], user.id)
        user.totp = TotpSecret(user_id=user.id, secret=sealed, last_step=0)
        get_session().commit()
    return seed


@pytest.fixture
def client(app: Flask, seed: bytes) -> FlaskClient:
    """A browser where "max" has just signed in."""
    client = app.test_client()
    sign_in(app, client, "max")
    return client


def _user(app: Flask, username: str = "max") -> User:
    """The account, in the current application context."""
    user = accounts.find(get_session(), username)
    assert user is not None
    return user


def _factors(app: Flask) -> tuple[bool, list[str]]:
    """Whether "max" has an authenticator app, and the names of their keys."""
    with app.app_context():
        user = _user(app)
        return user.totp is not None, sorted(key.name for key in user.webauthn)


def _log(app: Flask) -> list[tuple[str, str, dict[str, Any]]]:
    with app.app_context():
        entries = audit.list_entries(get_session(), audit.EntryFilter(), 500)
        return [(e.action, e.target, e.details) for e in reversed(entries)]


def _swap(value: Any, values: dict[str, str | None]) -> Any:
    if isinstance(value, dict):
        if value.get("personal") in values:
            return values[value["personal"]]
        return {key: _swap(item, values) for key, item in value.items()}
    return value


def _revealed(app: Flask) -> list[tuple[str, str, dict[str, Any]]]:
    """The log, with the values the entries refer to in place of the references."""
    with app.app_context():
        session = get_session()
        entries = audit.list_entries(session, audit.EntryFilter(), 500)
        shown = {
            item.ref: item.value
            for entry in entries
            for item in personal.reveal(session, entry.action, entry.details)
        }
        return [(e.action, e.target, _swap(e.details, shown)) for e in reversed(entries)]


def _password_step(app: Flask, password: str = PASSWORD) -> tuple[FlaskClient, TestResponse]:
    client = app.test_client()
    return client, client.post("/login", data={"username": "max", "password": password})


def _totp_opens(app: Flask, code: str) -> int:
    """Sign in with the password and this code; the status of the last step."""
    client, response = _password_step(app)
    assert response.location == "/login/verify"
    return client.post("/login/verify/totp", data={"code": code}).status_code


def _key_opens(app: Flask, key: SoftAuthenticator) -> int:
    """Sign in with the password and this key; the status of the first refusal, or 200."""
    client, _response = _password_step(app)
    options = client.post("/login/verify/webauthn/options")
    if options.status_code != 200:
        return options.status_code
    return client.post(
        "/login/verify/webauthn",
        data=key.get(options.get_data(as_text=True)),
        content_type="application/json",
    ).status_code


def _add_key(client: FlaskClient, name: str) -> SoftAuthenticator:
    key = SoftAuthenticator("pki.example.org", ORIGIN)
    options = client.post("/account/webauthn/options").get_data(as_text=True)
    added = client.post(
        "/account/webauthn",
        query_string={"name": name},
        data=key.create(options),
        content_type="application/json",
    )
    assert added.get_json() == {"redirect": "/account/"}
    assert done_code(client) == "webauthn"
    return key


def _id_of(app: Flask, model: Any) -> int:
    with app.app_context():
        return int(get_session().scalars(select(model)).one().id)


# Only after a recent sign-in ----------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/account/email"),
        ("POST", "/account/password"),
        ("GET", "/account/totp"),
        ("POST", "/account/totp"),
        ("POST", "/account/totp/remove"),
        ("POST", "/account/webauthn/options"),
        ("POST", "/account/webauthn"),
        ("POST", "/account/webauthn/1/remove"),
        ("POST", "/account/tokens"),
        ("POST", "/account/certificates/proof"),
        ("POST", "/account/certificates"),
    ],
)
def test_sensitive_changes_need_a_recent_sign_in(
    app: Flask, client: FlaskClient, method: str, path: str
) -> None:
    before = _log(app)
    with client.session_transaction() as cookie:
        cookie["auth"] = int(time.time()) - flows.FRESH_SECONDS - 1
    refused = client.open(path, method=method)
    assert refused.status_code == 403
    assert "sign in again" in refused.get_data(as_text=True).lower()
    assert _log(app) == before


# Password -----------------------------------------------------------------------------


def test_the_page_names_how_one_signed_in(client: FlaskClient) -> None:
    page = client.get("/account/?lang=fr").get_data(as_text=True)
    assert "<dd>Mot de passe et application d'authentification</dd>" in page
    assert "password+totp" not in page


def test_password_change(app: Flask, client: FlaskClient) -> None:
    data = {"current": PASSWORD, "password": NEW_PASSWORD, "confirm": NEW_PASSWORD}
    assert client.post("/account/password", data=data).status_code == 303
    assert _password_step(app)[1].status_code == 401
    assert _password_step(app, NEW_PASSWORD)[1].location == "/login/verify"
    assert ("auth.password.change", "user:max", {}) in _log(app)
    assert "horse" not in str(_log(app))


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"current": "wrong"}, "The current password is wrong."),
        ({"current": ""}, "The current password is wrong."),
        ({"confirm": PASSWORD}, "The two passwords differ."),
        ({"password": "short", "confirm": "short"}, "at least 12 characters"),
        ({"password": "x" * 2000, "confirm": "x" * 2000}, "too long"),
    ],
)
def test_refused_password_changes(
    app: Flask, client: FlaskClient, changes: dict[str, str], message: str
) -> None:
    other = app.test_client()
    sign_in(app, other, "max")
    data = {"current": PASSWORD, "password": NEW_PASSWORD, "confirm": NEW_PASSWORD, **changes}
    refused = client.post("/account/password", data=data)
    assert refused.status_code == 400
    assert message in refused.get_data(as_text=True)
    # The former password stays, and so do the other sessions.
    assert _password_step(app)[1].location == "/login/verify"
    assert other.get("/account/").status_code == 200


def test_wrong_current_passwords_count_as_failed_sign_ins(app: Flask, client: FlaskClient) -> None:
    """A session taken over cannot try passwords on the account page freely."""
    data = {"current": "wrong", "password": NEW_PASSWORD, "confirm": NEW_PASSWORD}
    for _ in range(locks.FREE_FAILURES):
        assert client.post("/account/password", data=data).status_code == 400
    # Locked from here: the right one is refused too, then sign-in.
    right = {**data, "current": PASSWORD}
    assert client.post("/account/password", data=right).status_code == 400
    assert _password_step(app)[1].status_code == 401
    failed = [e for e in _log(app) if e[0] == "auth.password.change" and e[2]]
    assert failed == [("auth.password.change", "user:max", {"reason": "wrong current password"})]


# Sessions -----------------------------------------------------------------------------


def test_sign_out_everywhere_else(app: Flask, client: FlaskClient) -> None:
    other, stranger = app.test_client(), app.test_client()
    sign_in(app, other, "max")
    sign_in(app, stranger, "olga", ("ra",))
    assert other.get("/account/").status_code == 200
    assert client.post("/account/sessions/end").status_code == 303
    assert client.get("/account/").status_code == 200
    assert other.get("/account/").status_code == 302
    assert stranger.get("/account/").status_code == 200
    assert ("auth.sessions.end", "user:max", {}) in _log(app)


# Authenticator application ------------------------------------------------------------


def _new_seed(client: FlaskClient) -> bytes:
    page = client.get("/account/totp").get_data(as_text=True)
    found = re.search(r'<code class="hash">([A-Z2-7 ]+)</code>', page)
    assert found is not None
    raw = found[1].replace(" ", "")
    return base64.b32decode(raw + "=" * (-len(raw) % 8))


def test_replace_the_authenticator_app(app: Flask, client: FlaskClient, seed: bytes) -> None:
    new = _new_seed(client)
    # Until a code confirms the new one, the former one stays.
    wrong = client.post("/account/totp", data={"code": "abcdef"})
    assert wrong.status_code == 400
    assert "This code is wrong" in wrong.get_data(as_text=True)
    step = totp.current_step()
    assert _totp_opens(app, totp.code_at(seed, step)) == 302
    confirmed = client.post("/account/totp", data={"code": totp.code_at(new, step)})
    assert confirmed.location == "/account/"
    assert done_code(client) == "totp"
    assert _totp_opens(app, totp.code_at(seed, step + 1)) == 401
    # The code that confirmed it was used: the next one opens.
    assert _totp_opens(app, totp.code_at(new, step)) == 401
    assert _totp_opens(app, totp.code_at(new, step + 1)) == 302
    added = [d for a, _t, d in _log(app) if a == "auth.factor.add"]
    assert added == [{"kind": "totp", "replaced": True}]


def test_a_seed_confirms_once(client: FlaskClient) -> None:
    """Without a seed shown before, or with one already used, start again."""
    code = {"code": "123456"}
    assert client.post("/account/totp", data=code).location == "/account/totp"
    new = _new_seed(client)
    good = {"code": totp.code_at(new, totp.current_step())}
    assert client.post("/account/totp", data=good).status_code == 303
    assert client.post("/account/totp", data=good).location == "/account/totp"


def test_remove_then_add_the_authenticator_app(
    app: Flask, client: FlaskClient, seed: bytes
) -> None:
    key = _add_key(client, "YubiKey")
    assert client.post("/account/totp/remove").location == "/account/"
    assert done_code(client) == "removed"
    assert _factors(app) == (False, ["YubiKey"])
    assert _totp_opens(app, totp.code_at(seed, totp.current_step())) != 302
    assert _key_opens(app, key) == 200
    # Nothing left to remove: no error, and nothing recorded.
    assert client.post("/account/totp/remove").location == "/account/"
    new = _new_seed(client)
    client.post("/account/totp", data={"code": totp.code_at(new, totp.current_step())})
    assert _factors(app) == (True, ["YubiKey"])
    # The name given to a key may be a person's: kept apart from the chain.
    assert "YubiKey" not in str(_log(app))
    changes = [(a, d) for a, _t, d in _revealed(app) if a.startswith("auth.factor.")]
    assert changes == [
        ("auth.factor.add", {"kind": "webauthn", "name": "YubiKey"}),
        ("auth.factor.remove", {"kind": "totp"}),
        ("auth.factor.add", {"kind": "totp", "replaced": False}),
    ]


@pytest.mark.parametrize("code", ["²²²²²²", "١٢٣٤٥٦", "12345", "1234567", "", "-12345"])
def test_odd_codes_are_wrong_codes(app: Flask, client: FlaskClient, code: str) -> None:
    """Digits of other scripts included: no error page when signing in."""
    assert _totp_opens(app, code) == 401
    _new_seed(client)
    assert client.post("/account/totp", data={"code": code}).status_code == 400


# Security keys ------------------------------------------------------------------------


def test_add_and_remove_a_security_key(app: Flask, client: FlaskClient) -> None:
    key = _add_key(client, "YubiKey")
    assert _key_opens(app, key) == 200
    # The browser is told which keys are there already.
    options = client.post("/account/webauthn/options").get_json()
    assert len(options["excludeCredentials"]) == 1
    removed = client.post(f"/account/webauthn/{_id_of(app, WebAuthnCredential)}/remove")
    assert removed.location == "/account/"
    assert done_code(client) == "removed"
    assert _factors(app) == (True, [])
    assert _key_opens(app, key) != 200


def test_the_last_key_stays(app: Flask, client: FlaskClient) -> None:
    _add_key(client, "YubiKey")
    assert "Remove YubiKey" in client.get("/account/").get_data(as_text=True)
    client.post("/account/totp/remove")
    page = client.get("/account/").get_data(as_text=True)
    assert "Remove YubiKey" not in page  # not offered: it would be refused
    assert "Your only factor: add another one to remove it." in page
    refused = client.post(f"/account/webauthn/{_id_of(app, WebAuthnCredential)}/remove")
    assert refused.status_code == 400
    assert "only one" in refused.get_data(as_text=True)
    assert _factors(app) == (False, ["YubiKey"])


def test_refused_security_keys(app: Flask, client: FlaskClient) -> None:
    key = SoftAuthenticator("pki.example.org", ORIGIN)

    def send(answer: str) -> TestResponse:
        return client.post("/account/webauthn", data=answer, content_type="application/json")

    options = client.post("/account/webauthn/options").get_data(as_text=True)
    assert send(key.create(options, origin="https://evil.example")).status_code == 400
    # The challenge was used up by the first try.
    assert send(key.create(options)).get_json()["error"].startswith("This took too long")
    client.post("/account/webauthn/options")
    assert send("not JSON").status_code == 400
    # A challenge is only good for a few minutes.
    options = client.post("/account/webauthn/options").get_data(as_text=True)
    with client.session_transaction() as cookie:
        cookie["webauthn"] = {
            **cookie["webauthn"],
            "at": int(time.time()) - flows.PENDING_SECONDS - 1,
        }
    assert send(key.create(options)).status_code == 400
    app.config["PUBLIC_URL"] = ""
    assert client.post("/account/webauthn/options").status_code == 400
    assert _factors(app) == (True, [])


def test_names_of_keys(app: Flask, client: FlaskClient) -> None:
    _add_key(client, "  ")
    _add_key(client, "x" * 100)
    assert _factors(app)[1] == ["Security key", "x" * 100]
    key = SoftAuthenticator("pki.example.org", ORIGIN)
    options = client.post("/account/webauthn/options").get_data(as_text=True)
    refused = client.post(
        "/account/webauthn",
        query_string={"name": "x" * 101},
        data=key.create(options),
        content_type="application/json",
    )
    assert refused.status_code == 400
    assert "name" in refused.get_json()["error"]  # the page's script shows it


# API tokens ---------------------------------------------------------------------------


def _token(
    client: FlaskClient, roles: tuple[str, ...] = ("auditor",), name: str = "script"
) -> dict[str, str]:
    page = client.post("/account/tokens", data={"name": name, "days": "30", "roles": list(roles)})
    found = re.search(r"aineca_[A-Za-z0-9_-]{40,}", page.get_data(as_text=True))
    assert found is not None
    assert found[0] not in client.get("/account/").get_data(as_text=True)
    return {"Authorization": f"Bearer {found[0]}"}


def test_revoke_a_token(app: Flask, client: FlaskClient) -> None:
    headers = _token(client)
    assert app.test_client().get("/api/v1/me", headers=headers).status_code == 200
    revoked = client.post(f"/account/tokens/{_id_of(app, ApiToken)}/revoke")
    assert revoked.location == "/account/"
    assert done_code(client) == "revoked"
    assert app.test_client().get("/api/v1/me", headers=headers).status_code == 401
    assert "script" not in str(_log(app))
    assert ("auth.token.create", "user:max") in [(a, t) for a, t, _d in _log(app)]
    assert ("auth.token.revoke", "user:max", {"name": "script"}) in _revealed(app)


@pytest.mark.parametrize(
    "data",
    [
        {"name": " ", "days": "30", "roles": "admin"},
        *(
            {"name": "script", "days": days, "roles": "admin"}
            for days in ("0", "366", "-1", "", "²", "9" * 5000)
        ),
    ],
)
def test_refused_tokens(app: Flask, client: FlaskClient, data: dict[str, str]) -> None:
    refused = client.post("/account/tokens", data=data)
    assert refused.status_code == 400
    assert "a lifetime from 1 to 365 days" in refused.get_data(as_text=True)
    with app.app_context():
        assert get_session().scalars(select(ApiToken)).first() is None


def test_an_administrator_revokes_a_token(app: Flask, client: FlaskClient) -> None:
    headers = _token(client)
    path = f"tokens/{_id_of(app, ApiToken)}/revoke"
    admin, auditor = app.test_client(), app.test_client()
    sign_in(app, admin, "root", ("admin",))
    sign_in(app, auditor, "ada", ("auditor",))
    assert auditor.post(f"/admin/users/max/{path}").status_code == 403
    # The token is found under its owner's account only.
    assert admin.post(f"/admin/users/ada/{path}").status_code == 404
    assert admin.post(f"/admin/users/nobody/{path}").status_code == 404
    assert app.test_client().get("/api/v1/me", headers=headers).status_code == 200
    assert admin.post(f"/admin/users/max/{path}").status_code == 303
    assert app.test_client().get("/api/v1/me", headers=headers).status_code == 401


# Client certificates ------------------------------------------------------------------


def _upload(client: FlaskClient, data: bytes, key: Any = None) -> TestResponse:
    response: TestResponse = register_certificate(
        client, data, key or ec.generate_private_key(ec.SECP384R1())
    )
    return response


def test_remove_a_client_certificate(app: Flask, client: FlaskClient) -> None:
    app.config["MTLS_BIND"] = "[::]:8443"
    robot = make_ca("Robot", ca=False)
    tls = {"gunicorn.socket": FakeTlsSocket(robot.certificate.public_bytes(Encoding.DER))}

    def opens() -> int:
        return app.test_client().get("/api/v1/me", environ_base=tls).status_code

    assert _upload(client, robot.pem, robot.key).status_code == 303
    assert opens() == 200
    removed = client.post(f"/account/certificates/{_id_of(app, ClientCertificate)}/remove")
    assert removed.location == "/account/"
    assert done_code(client) == "removed"
    assert opens() == 401
    action, _target, details = _log(app)[-1]
    assert action == "auth.certificate.remove"
    assert "Robot" not in str(details)
    with app.app_context():
        [shown] = personal.reveal(get_session(), action, details)
    assert shown.value == "CN=Robot,O=AINECA Tests,C=FR"


def test_refused_client_certificates(app: Flask, client: FlaskClient) -> None:
    app.config["MTLS_BIND"] = "[::]:8443"
    good, old = make_ca("Robot", ca=False), make_ca("Old", ca=False, days=1, age=10)
    other = app.test_client()
    sign_in(app, other, "olga", ("ra",))
    assert _upload(other, good.pem, good.key).status_code == 303
    for data, message in (
        (b"", "No readable certificate"),
        (b"nothing", "No readable certificate"),
        (old.pem, "not valid now"),
        # Another account has it: the API would not know who calls.
        (good.pem, "already registered"),
    ):
        refused = _upload(client, data, good.key if data == good.pem else old.key)
        assert refused.status_code == 400
        assert message in refused.get_data(as_text=True)
    with app.app_context():
        assert _user(app).certificates == []


# Someone else's -----------------------------------------------------------------------


def test_nobody_touches_another_account(app: Flask, client: FlaskClient) -> None:
    """The numbers in the addresses are guessable: they must not be enough."""
    app.config["MTLS_BIND"] = "[::]:8443"
    _add_key(client, "YubiKey")
    headers = _token(client)
    robot = make_ca("Robot", ca=False)
    _upload(client, robot.pem, robot.key)
    paths = [
        f"/account/webauthn/{_id_of(app, WebAuthnCredential)}/remove",
        f"/account/tokens/{_id_of(app, ApiToken)}/revoke",
        f"/account/certificates/{_id_of(app, ClientCertificate)}/remove",
    ]
    thief = app.test_client()
    sign_in(app, thief, "mallory", ("admin", "ca", "ra", "auditor"))
    for path in paths:
        assert thief.post(path).status_code == 404, path
    assert _factors(app) == (True, ["YubiKey"])
    assert app.test_client().get("/api/v1/me", headers=headers).status_code == 200
    with app.app_context():
        assert len(_user(app).certificates) == 1


def test_signing_out_ends_the_session_on_the_server(app: Flask, client: FlaskClient) -> None:
    name = app.config["SESSION_COOKIE_NAME"]
    cookie = client.get_cookie(name)
    assert cookie is not None
    copy = app.test_client()
    copy.set_cookie(name, cookie.value)
    assert copy.get("/account/").status_code == 200
    assert client.post("/logout").status_code == 303
    assert copy.get("/account/").status_code == 302


def test_sign_out_everywhere_else_may_revoke_the_tokens(app: Flask, client: FlaskClient) -> None:
    kept = _token(client)
    assert client.post("/account/sessions/end").status_code == 303
    assert app.test_client().get("/api/v1/me", headers=kept).status_code == 200
    data = {"revoke_tokens": "1"}
    assert client.post("/account/sessions/end", data=data).status_code == 303
    assert app.test_client().get("/api/v1/me", headers=kept).status_code == 401
    assert ("auth.token.revoke", "user:max", {"name": "script"}) in _revealed(app)


def test_a_new_password_may_revoke_the_tokens(app: Flask, client: FlaskClient) -> None:
    headers = _token(client)
    data = {"current": PASSWORD, "password": NEW_PASSWORD, "confirm": NEW_PASSWORD}
    assert client.post("/account/password", data={**data, "revoke_tokens": "1"}).status_code == 303
    assert app.test_client().get("/api/v1/me", headers=headers).status_code == 401


def test_a_token_acts_with_the_roles_chosen(app: Flask) -> None:
    owner = app.test_client()
    sign_in(app, owner, "ana", ("admin", "auditor"))
    full, narrow = _token(owner, ("admin", "auditor")), _token(owner, ("auditor",), "audit")
    api = app.test_client()
    assert "users.manage" in api.get("/api/v1/me", headers=full).get_json()["permissions"]
    permissions = api.get("/api/v1/me", headers=narrow).get_json()["permissions"]
    assert "users.manage" not in permissions
    assert "users.read" in permissions
    assert api.get("/api/v1/settings", headers=full).status_code == 200
    assert api.get("/api/v1/settings", headers=narrow).status_code == 403
    listed = api.get("/api/v1/me/tokens", headers=narrow).get_json()
    assert sorted(token["roles"] for token in listed) == [["admin", "auditor"], ["auditor"]]


@pytest.mark.parametrize("roles", [(), ("subscriber",), ("admin", "nobody")])
def test_a_token_takes_some_of_its_owners_roles(
    app: Flask, client: FlaskClient, roles: tuple[str, ...]
) -> None:
    refused = client.post(
        "/account/tokens", data={"name": "script", "days": "30", "roles": list(roles)}
    )
    assert refused.status_code == 400
    assert "Choose at least one of your roles" in refused.get_data(as_text=True)
    with app.app_context():
        assert get_session().scalars(select(ApiToken)).first() is None


def test_signing_out_elsewhere_revokes_tokens_unless_unticked(
    app: Flask, client: FlaskClient
) -> None:
    headers = _token(client)
    page = client.get("/account/").get_data(as_text=True)
    assert 'id="sessions-revoke-tokens" name="revoke_tokens" type="checkbox" value="1" checked' in (
        page
    )
    # A form sends an unticked box as nothing: the tokens stay.
    assert client.post("/account/sessions/end").status_code == 303
    assert app.test_client().get("/api/v1/me", headers=headers).status_code == 200
    assert client.post("/account/sessions/end", data={"revoke_tokens": "1"}).status_code == 303
    assert app.test_client().get("/api/v1/me", headers=headers).status_code == 401


def test_a_session_issued_again_keeps_its_age(app: Flask, client: FlaskClient) -> None:
    """A stale copy of a cookie cannot make itself fresh, nor revoke tokens."""
    headers = _token(client)
    with client.session_transaction() as cookie:
        cookie["auth"] = int(time.time()) - 16 * 60
    refused = client.post("/account/sessions/end", data={"revoke_tokens": "1"})
    assert refused.status_code == 403
    assert app.test_client().get("/api/v1/me", headers=headers).status_code == 200
    with client.session_transaction() as cookie:
        cookie["auth"] = signed_in = int(time.time()) - 10 * 60
    assert client.post("/account/sessions/end").status_code == 303
    with client.session_transaction() as cookie:
        assert cookie["auth"] == signed_in
    data = {"current": PASSWORD, "password": NEW_PASSWORD, "confirm": NEW_PASSWORD}
    assert client.post("/account/password", data=data).status_code == 303
    with client.session_transaction() as cookie:
        assert cookie["auth"] == signed_in


def test_a_new_password_keeps_the_tokens_if_asked(app: Flask, client: FlaskClient) -> None:
    headers = _token(client)
    wrong = {"current": "wrong", "password": NEW_PASSWORD, "confirm": NEW_PASSWORD}
    page = client.post("/account/password", data={**wrong, "revoke_tokens": ""})
    assert page.status_code == 400
    assert 'id="password-revoke-tokens" name="revoke_tokens" type="checkbox" value="1">' in (
        page.get_data(as_text=True)
    )
    failed = client.post("/account/password", data={**wrong, "revoke_tokens": "1"})
    assert failed.status_code == 400
    assert app.test_client().get("/api/v1/me", headers=headers).status_code == 200
    data = {"current": PASSWORD, "password": NEW_PASSWORD, "confirm": NEW_PASSWORD}
    assert client.post("/account/password", data=data).status_code == 303
    assert app.test_client().get("/api/v1/me", headers=headers).status_code == 200


def test_a_token_loses_the_roles_its_owner_loses(app: Flask) -> None:
    sign_in(app, app.test_client(), "root", ("admin",))
    owner = app.test_client()
    sign_in(app, owner, "ana", ("admin", "auditor"))
    headers = _token(owner, ("admin", "auditor"))
    with app.app_context():
        ana = accounts.find(get_session(), "ana")
        assert ana is not None
        accounts.update(get_session(), ana, actor="test", acting_user=None, roles=["auditor"])
        get_session().commit()
    permissions = app.test_client().get("/api/v1/me", headers=headers).get_json()["permissions"]
    assert "users.manage" not in permissions


def test_a_session_that_ended_ends_its_copies(app: Flask, client: FlaskClient) -> None:
    name = app.config["SESSION_COOKIE_NAME"]
    cookie = client.get_cookie(name)
    assert cookie is not None
    copy = app.test_client()
    copy.set_cookie(name, cookie.value)
    with client.session_transaction() as kept:
        kept["seen"] = int(time.time()) - app.config["AUTH_IDLE_MINUTES"] * 60 - 1
    assert client.get("/account/").status_code == 302
    # The copy was kept alive meanwhile, but its row went with the session.
    assert copy.get("/account/").status_code == 302


def test_expired_sessions_are_deleted(app: Flask, client: FlaskClient) -> None:
    with app.app_context():
        session = get_session()
        old = chain.now() - datetime.timedelta(hours=app.config["AUTH_SESSION_HOURS"] + 1)
        session.execute(update(WebSession).values(started=old))
        session.commit()
    with app.test_request_context():
        user = accounts.find(get_session(), "max")
        assert user is not None
        start_session(user, "password+totp")
        get_session().commit()
        rows = get_session().scalars(select(WebSession)).all()
        assert all(row.started > old for row in rows)
