# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared fixtures.

Tests that need PostgreSQL and Valkey read their URLs from
``TEST_DATABASE_URL`` and ``TEST_REDIS_URL``. Without them those
tests are skipped, unless ``TEST_REQUIRE_SERVICES=1`` (as in CI), which turns
the skip into a failure so that CI can never pass by skipping.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
from collections.abc import Iterator
from typing import Any

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import event, make_url

TEST_SECRET = "test-secret-key-not-for-production"


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the developer's AINECA_* variables and /etc config out of tests."""
    for name in list(os.environ):
        if name.startswith("AINECA_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("AINECA_CONFIG", os.devnull)


@pytest.fixture(autouse=True)
def _english(monkeypatch: pytest.MonkeyPatch) -> None:
    """Commands speak English unless a test asks for another language."""
    monkeypatch.setenv("LANGUAGE", "en")


@pytest.fixture(autouse=True)
def _fresh_local_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each test starts with no failed sign-ins counted in the process."""
    from aineca.auth import flows

    monkeypatch.setattr(flows, "_local", flows._LocalCounts())


@pytest.fixture(autouse=True)
def _no_json_logs_left() -> Iterator[None]:
    """A test that starts a service leaves the process's logs as they were."""
    from aineca.logjson import OWN

    root = logging.getLogger()
    level = root.level
    yield
    for handler in root.handlers[:]:
        if getattr(handler, OWN, False):
            root.removeHandler(handler)
    root.setLevel(level)


def gunicorn_arbiter(loglevel: str = "info") -> Any:
    """A stand-in for gunicorn's arbiter, as its start-up hooks receive it."""
    from types import SimpleNamespace

    return SimpleNamespace(cfg=SimpleNamespace(loglevel=loglevel))


def done_code(client: FlaskClient) -> str:
    """What the last form did, as the page it leads to says it once."""
    with client.session_transaction() as cookie:
        found = [text for category, text in cookie.get("_flashes", []) if category == "done"]
    return found[-1] if found else ""


def role_for(database_url: str, name: str) -> str:
    """A PostgreSQL role for one test database.

    Roles belong to the whole server: two suites run at once, each on its
    own database, would otherwise make and drop the same role.
    """
    role = f"{name}-{make_url(database_url).database}"
    # What ``db grant-signer`` accepts, and short enough for PostgreSQL to keep whole.
    assert re.fullmatch(r"[a-z_][a-z0-9_-]{0,62}", role), f"no test role can be named {role}"
    return role


def make_app(**overrides: Any) -> Flask:
    """Create an application configured for tests."""
    from aineca import create_app

    settings: dict[str, Any] = {"SECRET_KEY": TEST_SECRET, "TESTING": True, "AUDIT_SYSLOG": "off"}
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
def service_app(audit_app: Flask) -> Flask:
    """A migrated application in demo mode."""
    audit_app.config["DEMO_MODE"] = True
    return audit_app


@pytest.fixture
def audit_app(database_url: str, redis_url: str) -> Flask:
    """An application on a freshly migrated database (the audit chain is
    append-only, so each test starts from an empty schema)."""
    from sqlalchemy import create_engine, text

    engine = create_engine(database_url)
    with engine.begin() as connection:
        connection.execute(text("DROP SCHEMA public CASCADE"))
        connection.execute(text("CREATE SCHEMA public"))
    engine.dispose()
    app = make_app(DATABASE_URL=database_url, REDIS_URL=redis_url, AUDIT_SYSLOG="off")
    result = app.test_cli_runner().invoke(args=["db", "upgrade"])
    assert result.exit_code == 0, result.output
    return app


@pytest.fixture
def db_app(audit_app: Flask) -> Flask:
    """An application on a freshly migrated database."""
    return audit_app


def sign_in(
    app: Flask,
    client: FlaskClient,
    username: str = "tester",
    roles: tuple[str, ...] = ("admin", "ca", "ra", "auditor"),
) -> int:
    """Open a session for an account as if it had signed in with two factors.

    The account is created (without a password or factor) when missing.

    Returns:
        The account's id.
    """
    import hashlib
    import secrets
    import time

    from aineca.auth import accounts
    from aineca.db import get_session
    from aineca.models.auth import User, UserRole, WebSession

    with app.app_context():
        session = get_session()
        user = accounts.find(session, username)
        if user is None:
            # Made directly, so that the audit chain stays as the test expects.
            user = User(
                username=username,
                display_name="",
                email="",
                active=True,
                password_hash="",
                session_epoch=0,
                roles=[UserRole(role=role) for role in roles],
            )
            session.add(user)
            session.commit()
        uid, epoch = user.id, user.session_epoch
        sid = secrets.token_urlsafe(32)
        session.add(WebSession(id_hash=hashlib.sha256(sid.encode()).digest(), user_id=uid))
        session.commit()
    now = int(time.time())
    with client.session_transaction() as cookie:
        cookie.update(uid=uid, sid=sid, epoch=epoch, auth=now, seen=now, via="password+totp")
    return uid


def api_headers(
    app: Flask, username: str = "robot", roles: tuple[str, ...] = ("admin", "ca", "ra", "auditor")
) -> dict[str, str]:
    """An Authorization header with a new API token for an account."""
    from aineca.auth import accounts, tokens
    from aineca.db import get_session

    sign_in(app, app.test_client(), username, roles)
    with app.app_context():
        session = get_session()
        user = accounts.find(session, username)
        assert user is not None
        _token, secret = tokens.create(session, user, "tests", 1, user.role_names)
        session.commit()
    return {"Authorization": f"Bearer {secret}"}


@pytest.fixture
def admin_client(db_app: Flask) -> FlaskClient:
    """A client signed in with every role."""
    client = db_app.test_client()
    sign_in(db_app, client)
    return client


class FakeTlsSocket:
    """Stands for gunicorn's TLS socket on the mTLS listener (``gunicorn.socket``)."""

    def __init__(self, der: bytes = b"") -> None:
        """Present a client certificate.

        Args:
            der: The certificate in DER, or nothing.
        """
        self.der = der

    def getpeercert(self, binary_form: bool = False) -> Any:
        """Return the certificate as ``ssl.SSLSocket.getpeercert`` does."""
        return self.der if binary_form else {}


def sign_statement(key: Any, data: bytes) -> bytes:
    """Sign as the account page asks: ``openssl dgst -sha256`` or ``pkeyutl -rawin``."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(data, ec.ECDSA(hashes.SHA256()))
    if isinstance(key, rsa.RSAPrivateKey):
        return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    signed: bytes = key.sign(data)
    return signed


def proof_code(client: FlaskClient) -> str:
    """Start a proof on the account page, and read its code there."""
    import re

    page = client.post("/account/certificates/proof").get_data(as_text=True)
    found = re.search(r'name="code" value="([^"]+)"', page)
    assert found is not None, "no proof started"
    return found.group(1)


def register_certificate(client: FlaskClient, data: bytes, key: Any) -> Any:
    """Register a client certificate on the account page, with a signature made with ``key``."""
    import io

    from aineca.auth import certproof

    code = proof_code(client)
    signature = sign_statement(key, certproof.statement(code))
    return client.post(
        "/account/certificates",
        data={
            "code": code,
            "certificate": (io.BytesIO(data), "certificate.pem"),
            "signature": (io.BytesIO(signature), "signature.bin"),
        },
        content_type="multipart/form-data",
    )


def fingerprint_of(data: bytes) -> str:
    """A certificate's SHA-256, as its ceremony record holds it (ADR 0039)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    try:
        certificate = x509.load_pem_x509_certificate(data)
    except ValueError:
        try:
            certificate = x509.load_der_x509_certificate(data)
        except ValueError:
            return ""  # not a certificate: refused for that
    return certificate.fingerprint(hashes.SHA256()).hex()


@contextlib.contextmanager
def counted_statements(app: Flask) -> Iterator[list[str]]:
    """Note each statement sent to the database while the block runs."""
    from aineca.db import get_engine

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
