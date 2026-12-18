# SPDX-License-Identifier: GPL-3.0-or-later
"""A certificate under a revoked CA: shown as such, refused on the mTLS listener."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select, text

from aineca import authorities, registration, revocation
from aineca.auth import accounts
from aineca.db import get_engine, get_session
from aineca.models.auth import ClientCertificate
from aineca.models.ra import Certificate
from aineca.signer import service
from tests.conftest import FakeTlsSocket, api_headers, proof_code, sign_in
from tests.registration import (
    SignerStore,
    add_profile,
    allow,
    approve,
    certificate_of,
    file_request,
    install,
    make_csr,
    rule,
    run_signer,
    signer_store,
)

pytestmark = pytest.mark.services
CSR = make_csr("www.example.org", ["www.example.org"])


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
    rule(db_app, "web", 1, ["rita"])
    allow(db_app, "sam", ["web"])
    yield db_app
    service.detach()


def _client(app: Flask, username: str, *roles: str) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, username, roles)
    return client


def test_a_certificate_under_a_revoked_ca_is_neither_shown_valid_nor_accepted(
    app: Flask,
) -> None:
    app.config["MTLS_BIND"] = "[::]:8443"
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    run_signer(app)
    issued = certificate_of(app, number).id
    with app.app_context():
        session = get_session()
        found = session.get(Certificate, issued)
        sam = accounts.find(session, "sam")
        assert found is not None
        assert sam is not None
        der = found.certificate
        session.add(
            ClientCertificate(
                user_id=sam.id,
                fingerprint=found.fingerprint,
                subject=found.subject,
                issuer="issuing-classical",
                not_after=found.not_after,
            )
        )
        session.commit()
    on_mtls: dict[str, Any] = {"gunicorn.socket": FakeTlsSocket(der)}
    assert app.test_client().get("/api/v1/me", environ_base=on_mtls).status_code == 200
    page = _client(app, "rita", "ra").get(f"/ra/certificates/{issued}").get_data(as_text=True)
    assert "CA revoked" not in page
    # Its issuing CA revoked as an administrator does, the signer serving the root's key.
    with app.app_context():
        session = get_session()
        issuing = authorities.find(session, "issuing-classical")
        assert issuing is not None
        revocation.revoke_authority(session, issuing, actor="carl", reason="ca_compromise")
        session.commit()
    assert app.test_client().get("/api/v1/me", environ_base=on_mtls).status_code == 401
    page = _client(app, "rita", "ra").get(f"/ra/certificates/{issued}").get_data(as_text=True)
    assert "CA revoked" in page
    mine = _client(app, "sam", "subscriber").get(f"/my/certificates/{issued}")
    assert "CA revoked" in mine.get_data(as_text=True)
    headers = {"Authorization": api_headers(app, "sam")["Authorization"]}
    mine_api = app.test_client().get(f"/api/v1/my/certificates/{issued}", headers=headers)
    assert mine_api.get_json()["ca_revoked"] is True
    assert mine_api.get_json()["state"] == "valid"
    listed = app.test_client().get("/api/v1/my/certificates", headers=headers).get_json()
    assert [c["ca_revoked"] for c in listed] == [True]
    # Revoked itself: its own state comes first.
    with app.app_context():
        session = get_session()
        found = session.get(Certificate, issued)
        assert found is not None
        registration.revoke(session, found, actor="rita", reason="superseded")
        session.commit()
    page = _client(app, "rita", "ra").get(f"/ra/certificates/{issued}").get_data(as_text=True)
    assert ">revoked<" in page
    assert "CA revoked" not in page


def test_the_cas_below_a_revoked_one_say_so(app: Flask) -> None:
    carl = _client(app, "carl", "ca")
    assert "a CA above is revoked" not in carl.get("/ca/").get_data(as_text=True)
    # A root is never revoked through AINECA; a CA two levels up stands for it here.
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text(
                "UPDATE certificate_authorities SET revoked_at = now(), "
                "revocation_reason = 'ca_compromise' WHERE name = 'root-classical'"
            )
        )
    assert "a CA above is revoked" in carl.get("/ca/").get_data(as_text=True)


def test_a_certificate_aineca_revoked_is_not_registered(app: Flask) -> None:
    app.config["MTLS_BIND"] = "[::]:8443"
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    run_signer(app)
    issued = certificate_of(app, number).id
    with app.app_context():
        session = get_session()
        found = session.get(Certificate, issued)
        assert found is not None
        der = found.certificate
        registration.revoke(session, found, actor="rita", reason="superseded")
        session.commit()
    code = proof_code(_client(app, "sam", "subscriber"))
    on_mtls: dict[str, Any] = {"gunicorn.socket": FakeTlsSocket(der)}
    sent = app.test_client().post(
        "/api/v1/certificate-registrations", environ_base=on_mtls, json={"code": code}
    )
    assert sent.status_code == 409
    with app.app_context():
        assert get_session().scalars(select(ClientCertificate)).first() is None
