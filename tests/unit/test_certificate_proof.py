# SPDX-License-Identifier: GPL-3.0-or-later
"""Registering a client certificate needs proof of its key, in one of two ways."""

from __future__ import annotations

import datetime
import io
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa
from cryptography.x509.oid import NameOID
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select, update

from aineca import audit
from aineca.audit import personal
from aineca.auth import accounts, certproof
from aineca.db import get_session
from aineca.models.audit import PersonalValue
from aineca.models.auth import CertificateChallenge, ClientCertificate, User
from tests.conftest import (
    FakeTlsSocket,
    proof_code,
    register_certificate,
    sign_in,
    sign_statement,
)

pytestmark = pytest.mark.services

ISSUER = ec.generate_private_key(ec.SECP384R1())


def _certificate(key: Any, days: int = 30) -> tuple[bytes, bytes]:
    """A client certificate for ``key``, issued by a test CA: PEM and DER."""
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "robot")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Client CA")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .sign(ISSUER, hashes.SHA384())
    )
    return cert.public_bytes(serialization.Encoding.PEM), cert.public_bytes(
        serialization.Encoding.DER
    )


def _registered(app: Flask) -> list[ClientCertificate]:
    with app.app_context():
        return list(get_session().scalars(select(ClientCertificate)))


def _send(client: FlaskClient, code: str, pem: bytes, signature: bytes) -> Any:
    return client.post(
        "/account/certificates",
        data={
            "code": code,
            "certificate": (io.BytesIO(pem), "c.pem"),
            "signature": (io.BytesIO(signature), "s.bin"),
        },
        content_type="multipart/form-data",
    )


@pytest.fixture
def max_client(db_app: Flask) -> FlaskClient:
    db_app.config.update(MTLS_BIND="[::]:8443", WTF_CSRF_ENABLED=False)
    client = db_app.test_client()
    sign_in(db_app, client, "max", ("ra",))
    return client


def test_a_certificate_alone_is_not_registered(db_app: Flask, max_client: FlaskClient) -> None:
    pem, _der = _certificate(ec.generate_private_key(ec.SECP384R1()))
    sent = max_client.post(
        "/account/certificates",
        data={"certificate": (io.BytesIO(pem), "c.pem")},
        content_type="multipart/form-data",
    )
    assert sent.status_code == 400
    assert _registered(db_app) == []


@pytest.mark.parametrize(
    "make",
    [
        lambda: ec.generate_private_key(ec.SECP384R1()),
        lambda: rsa.generate_private_key(65537, 3072),
        ed25519.Ed25519PrivateKey.generate,
        mldsa.MLDSA65PrivateKey.generate,
    ],
    ids=["ec", "rsa", "ed25519", "ml-dsa"],
)
def test_a_signature_proves_the_key(db_app: Flask, max_client: FlaskClient, make: Any) -> None:
    key = make()
    pem, _der = _certificate(key)
    assert register_certificate(max_client, pem, key).status_code == 303
    [row] = _registered(db_app)
    with db_app.app_context():
        entry = audit.list_entries(get_session(), audit.EntryFilter(), 1)[0]
        assert entry.action == "auth.certificate.add"
        assert entry.details["proof"] == "signature"
        # The subject names a person, often, and so may the issuer of one
        # made by that person: kept apart from the chain.
        assert "robot" not in str(entry.details)
        assert "Client CA" not in str(entry.details)
        shown = personal.reveal(get_session(), entry.action, entry.details)
        assert [(item.field, item.value) for item in shown] == [
            ("subject", "CN=robot"),
            ("issuer", "CN=Client CA"),
        ]
        assert get_session().scalars(select(CertificateChallenge)).first() is None
    assert row.subject == "CN=robot"


def test_a_wrong_signature_is_refused_and_the_code_stays(
    db_app: Flask, max_client: FlaskClient
) -> None:
    key, other = ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP384R1())
    pem, _der = _certificate(key)
    code = proof_code(max_client)
    for signature in (
        sign_statement(other, certproof.statement(code)),
        sign_statement(key, certproof.statement("x" * certproof.CODE_LENGTH)),
        sign_statement(key, certproof.statement(code) + b"\n"),
        b"",
    ):
        refused = _send(max_client, code, pem, signature)
        assert refused.status_code == 400
        assert code in refused.get_data(as_text=True)
    assert _registered(db_app) == []
    assert (
        _send(max_client, code, pem, sign_statement(key, certproof.statement(code))).status_code
        == 303
    )


def test_a_code_is_for_one_account_ten_minutes_and_one_use(
    db_app: Flask, max_client: FlaskClient
) -> None:
    key = ec.generate_private_key(ec.SECP384R1())
    pem, _der = _certificate(key)
    eve = db_app.test_client()
    sign_in(db_app, eve, "eve", ("ra",))
    code = proof_code(max_client)
    signature = sign_statement(key, certproof.statement(code))
    assert _send(eve, code, pem, signature).status_code == 400
    # A new proof replaces the old one.
    newer = proof_code(max_client)
    assert _send(max_client, code, pem, signature).status_code == 400
    signature = sign_statement(key, certproof.statement(newer))
    with db_app.app_context():
        get_session().execute(
            update(CertificateChallenge).values(
                expires=datetime.datetime.now(datetime.UTC) - datetime.timedelta(seconds=1)
            )
        )
        get_session().commit()
    assert _send(max_client, newer, pem, signature).status_code == 400
    assert _registered(db_app) == []
    last = proof_code(max_client)
    assert (
        _send(max_client, last, pem, sign_statement(key, certproof.statement(last))).status_code
        == 303
    )
    assert (
        _send(max_client, last, pem, sign_statement(key, certproof.statement(last))).status_code
        == 400
    )


def test_the_mtls_listener_registers_what_its_handshake_proved(
    db_app: Flask, max_client: FlaskClient
) -> None:
    key = ec.generate_private_key(ec.SECP384R1())
    _pem, der = _certificate(key)
    api, url = db_app.test_client(), "/api/v1/certificate-registrations"
    on_mtls = {"gunicorn.socket": FakeTlsSocket(der)}
    code = proof_code(max_client)
    # No certificate presented, an unknown code, a disabled account: refused.
    bare = api.post(url, environ_base={"gunicorn.socket": FakeTlsSocket()}, json={"code": code})
    assert bare.status_code == 400
    assert api.post(url, environ_base=on_mtls, json={"code": "y" * 32}).status_code == 409
    with db_app.app_context():
        get_session().execute(update(User).where(User.username == "max").values(active=False))
        get_session().commit()
    assert api.post(url, environ_base=on_mtls, json={"code": code}).status_code == 409
    with db_app.app_context():
        get_session().execute(update(User).where(User.username == "max").values(active=True))
        get_session().commit()
    sent = api.post(url, environ_base=on_mtls, json={"code": code})
    assert sent.status_code == 201
    assert sent.get_json()["username"] == "max"
    assert api.get("/api/v1/me", environ_base=on_mtls).get_json()["via"] == "certificate"
    with db_app.app_context():
        entry = audit.list_entries(get_session(), audit.EntryFilter(), 1)[0]
    assert (entry.action, entry.actor, entry.details["proof"]) == (
        "auth.certificate.add",
        "max (mTLS)",
        "mtls",
    )


def test_an_rsa_pss_signature_is_taken_too(db_app: Flask, max_client: FlaskClient) -> None:
    key = rsa.generate_private_key(65537, 3072)
    pem, _der = _certificate(key)
    code = proof_code(max_client)
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    signature = key.sign(certproof.statement(code), pss, hashes.SHA256())
    assert _send(max_client, code, pem, signature).status_code == 303


@pytest.mark.parametrize(
    "code", ["", "short", "' or 1=1 --" + "x" * 21, "<b>" + "x" * 29, "é" * 32]
)
def test_odd_codes_are_refused_and_never_shown(
    db_app: Flask, max_client: FlaskClient, code: str
) -> None:
    key = ec.generate_private_key(ec.SECP384R1())
    pem, _der = _certificate(key)
    proof_code(max_client)
    refused = _send(max_client, code, pem, b"x")
    assert refused.status_code == 400
    page = refused.get_data(as_text=True)
    assert 'name="code"' not in page
    assert "expired or was replaced" in page


def test_ending_the_sessions_ends_the_proof(db_app: Flask, max_client: FlaskClient) -> None:
    code = proof_code(max_client)
    with db_app.app_context():
        session = get_session()
        user = session.scalars(select(User).where(User.username == "max")).one()
        accounts.end_sessions(session, user)
        session.commit()
        assert session.scalars(select(CertificateChallenge)).first() is None
    _pem, der = _certificate(ec.generate_private_key(ec.SECP384R1()))
    sent = db_app.test_client().post(
        "/api/v1/certificate-registrations",
        environ_base={"gunicorn.socket": FakeTlsSocket(der)},
        json={"code": code},
    )
    assert sent.status_code == 409


def test_an_expired_code_and_wrong_codes_over_mtls(db_app: Flask, max_client: FlaskClient) -> None:
    _pem, der = _certificate(ec.generate_private_key(ec.SECP384R1()))
    api, url = db_app.test_client(), "/api/v1/certificate-registrations"
    on_mtls = {"gunicorn.socket": FakeTlsSocket(der)}
    code = proof_code(max_client)
    with db_app.app_context():
        get_session().execute(
            update(CertificateChallenge).values(
                expires=datetime.datetime.now(datetime.UTC) - datetime.timedelta(seconds=1)
            )
        )
        get_session().commit()
    assert api.post(url, environ_base=on_mtls, json={"code": code}).status_code == 409
    assert api.post(url, environ_base=on_mtls, json={"code": "z" * 32}).status_code == 409
    with db_app.app_context():
        failed = [
            e
            for e in audit.list_entries(get_session(), audit.EntryFilter())
            if e.action == "auth.certificate.add" and e.outcome == "failed"
        ]
    # One entry per address and window, not one per try.
    assert len(failed) == 1
    with db_app.app_context():
        [shown] = personal.reveal(get_session(), failed[0].action, failed[0].details)
        assert shown.field == "subject"
        assert shown.value is not None
        assert shown.value not in str(failed[0].details)
        # Whoever's certificate it was: tied to no account.
        assert get_session().get(PersonalValue, shown.ref).user_id is None  # type: ignore[union-attr]
    assert _registered(db_app) == []


def test_a_browser_cannot_be_made_to_register_its_certificate(
    db_app: Flask, max_client: FlaskClient
) -> None:
    """Mallory's code, the victim's browser: the page of another site is refused."""
    code = proof_code(max_client)
    _pem, der = _certificate(ec.generate_private_key(ec.SECP384R1()))
    on_mtls = {"gunicorn.socket": FakeTlsSocket(der)}
    api = db_app.test_client()
    for headers in ({"Sec-Fetch-Site": "cross-site"}, {"Origin": "https://evil.example"}):
        sent = api.post(
            "/api/v1/certificate-registrations",
            environ_base=on_mtls,
            headers=headers,
            json={"code": code},
        )
        assert sent.status_code == 403
    # A form can send only those types; JSON needs the browser to ask first.
    form = api.post(
        "/api/v1/certificate-registrations",
        environ_base=on_mtls,
        data={"code": code},
        content_type="application/x-www-form-urlencoded",
    )
    assert form.status_code == 415
    assert _registered(db_app) == []
