# SPDX-License-Identifier: GPL-3.0-or-later
"""What nobody can act on is shown: orphan revocations, profiles unable to issue, refusals."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select, text

from aineca import registration
from aineca.auth import accounts
from aineca.db import get_engine, get_session
from aineca.models.pki import Profile
from aineca.models.ra import Certificate
from aineca.profiles import ProfileError
from aineca.signer import service
from tests.conftest import api_headers, sign_in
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


def test_a_revocation_request_nobody_can_decide_is_shown(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    run_signer(app)
    issued = certificate_of(app, number).id
    with app.app_context():
        session = get_session()
        found = session.get(Certificate, issued)
        assert found is not None
        registration.ask_revocation(session, found, actor="sam", reason="key_compromise")
        rita = accounts.find(session, "rita")
        assert rita is not None
        accounts.update(session, rita, actor="ada", acting_user=None, active=False)
        session.commit()
    page = _client(app, "carl", "ca").get("/ca/").get_data(as_text=True)
    assert "Revocation requests nobody can decide on" in page
    mine = _client(app, "sam", "subscriber").get(f"/my/certificates/{issued}")
    assert "No registration officer can decide on it at the moment" in mine.get_data(as_text=True)
    # An officer attached again: nothing more to show.
    sign_in(app, app.test_client(), "otto", ("ra",))
    rule(app, "web", 1, ["otto"])
    page = _client(app, "carl", "ca").get("/ca/").get_data(as_text=True)
    assert "Revocation requests nobody can decide on" not in page


def test_a_profile_whose_ca_is_revoked_takes_no_request(app: Flask) -> None:
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text(
                "UPDATE certificate_authorities SET revoked_at = now(), "
                "revocation_reason = 'ca_compromise'"
            )
        )
    with pytest.raises(ProfileError) as refused:
        file_request(app, "sam", CSR)
    assert "ca-revoked" in [p.code for p in refused.value.problems]
    page = _client(app, "carl", "ca").get("/ca/profiles/").get_data(as_text=True)
    assert "CA revoked" in page
    assert ">ready<" not in page


def test_a_request_refused_by_the_signer_is_listed_by_default(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text("UPDATE certificate_requests SET days = 5000"))
    run_signer(app)
    rita = _client(app, "rita", "ra")
    page = rita.get("/ra/").get_data(as_text=True)
    assert f"/ra/requests/{number}" in page
    assert "to decide on (1)" in page
    assert f"/ra/requests/{number}" not in rita.get("/ra/?status=pending").get_data(as_text=True)


@pytest.mark.parametrize(
    ("change", "code", "badge"),
    [
        ("DELETE FROM signer_keys", "no-signer", "no signer"),
        ("DELETE FROM profile_officers", "no-officers", "too few officers"),
        ("UPDATE profiles SET active = false", "disabled", "disabled"),
    ],
)
def test_a_profile_says_why_it_cannot_issue(app: Flask, change: str, code: str, badge: str) -> None:
    with app.app_context():
        profile = get_session().scalars(select(Profile)).one()
        assert registration.unready(get_session(), profile) == []
    page = _client(app, "carl", "ca").get("/ca/profiles/").get_data(as_text=True)
    assert ">ready<" in page
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text(change))
    with app.app_context():
        profile = get_session().scalars(select(Profile)).one()
        assert registration.unready(get_session(), profile) == [code]
    page = _client(app, "carl", "ca").get("/ca/profiles/").get_data(as_text=True)
    assert badge in page
    assert ">ready<" not in page


@pytest.mark.parametrize(
    ("change", "code"),
    [
        (
            "UPDATE certificate_authorities SET revoked_at = now(), "
            "revocation_reason = 'ca_compromise' WHERE algorithm = 'ml-dsa-65'",
            "ca-revoked",
        ),
        (
            "UPDATE certificate_authorities SET not_before = now() - interval '2 days', "
            "not_after = now() - interval '1 day' WHERE algorithm = 'ml-dsa-65'",
            "ca-expired",
        ),
    ],
)
def test_only_the_ca_of_the_key_blocks_a_request(app: Flask, change: str, code: str) -> None:
    with app.app_context(), get_engine().begin() as connection:
        assert connection.execute(text(change)).rowcount == 2
    with app.app_context():
        profile = get_session().scalars(select(Profile)).one()
        assert code in registration.unready(get_session(), profile)
    # The classical hierarchy still issues.
    file_request(app, "sam", CSR)
    pqc = make_csr("www.example.org", ["www.example.org"], key=mldsa.MLDSA65PrivateKey.generate())
    with pytest.raises(ProfileError) as refused:
        file_request(app, "sam", pqc)
    assert code in [p.code for p in refused.value.problems]


def test_the_list_of_requests_to_decide_on(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    rita = _client(app, "rita", "ra")
    assert rita.get("/ra/?status=bogus").status_code == 404
    assert "to decide on (1)" in rita.get("/ra/").get_data(as_text=True)
    # An officer of another profile does not count it.
    page = _client(app, "olga", "ra").get("/ra/").get_data(as_text=True)
    assert "to decide on (0)" in page
    assert f"/ra/requests/{number}" not in page
    api = app.test_client()
    headers = {"headers": api_headers(app, "ra-bot", ("ra",))}
    rule(app, "web", 1, ["rita", "ra-bot"])
    url = "/api/v1/registration/requests"
    assert [r["id"] for r in api.get(f"{url}?status=open", **headers).get_json()] == [number]
    assert api.get(f"{url}?status=bogus", **headers).status_code == 422


def test_the_alert_leaves_out_what_is_no_longer_valid(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    run_signer(app)
    issued = certificate_of(app, number).id
    with app.app_context():
        session = get_session()
        found = session.get(Certificate, issued)
        assert found is not None
        registration.ask_revocation(session, found, actor="sam", reason="superseded")
        session.execute(text("DELETE FROM profile_officers"))
        assert len(registration.unattended_revocations(session)) == 1
        session.commit()
    assert _client(app, "rita", "ra").get("/ca/").status_code == 403
    # A certificate revoked meanwhile is no longer shown.
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text(
                "UPDATE certificates SET revoked_at = now(), revoked_by = 'ada', "
                "revocation_reason = 'superseded'"
            )
        )
    with app.app_context():
        assert registration.unattended_revocations(get_session()) == []
