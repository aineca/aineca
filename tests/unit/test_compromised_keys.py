# SPDX-License-Identifier: GPL-3.0-or-later
"""A key reported as compromised: nothing signed for it again, its other certificates offered."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError

from aineca import registration
from aineca.db import get_engine, get_session
from aineca.models.ra import Certificate, CertificateRequest, CompromisedKey
from aineca.models.status import OCSPResponse
from aineca.signer import service
from tests.conftest import sign_in
from tests.registration import (
    SignerStore,
    add_profile,
    allow,
    approve,
    attach_everywhere,
    certificate_of,
    file_request,
    install,
    make_csr,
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
    attach_everywhere(db_app, "rita")
    allow(db_app, "sam", ["web"])
    yield db_app
    service.detach()


def _rita(app: Flask) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, "rita", ("ra",))
    return client


def _revoke(app: Flask, number: int, reason: str) -> None:
    with app.app_context():
        session = get_session()
        found = session.get(Certificate, number)
        assert found is not None
        registration.revoke(session, found, actor="rita", reason=reason)
        session.commit()


def test_an_approved_request_of_a_compromised_key_is_not_signed(app: Flask) -> None:
    first = file_request(app, "sam", CSR)
    assert approve(app, first, "rita")
    run_signer(app)
    issued = certificate_of(app, first).id
    second = file_request(app, "sam", CSR)
    assert approve(app, second, "rita")  # queued, not signed yet
    _revoke(app, issued, "key_compromise")
    run_signer(app)
    with app.app_context():
        request = get_session().get(CertificateRequest, second)
        assert request is not None
        assert request.status == "failed"


def test_a_revoked_certificate_key_can_be_reported_compromised(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    run_signer(app)
    issued = certificate_of(app, number).id
    _revoke(app, issued, "superseded")
    answer = _rita(app).post(f"/ra/certificates/{issued}/key-compromise")
    assert answer.status_code == 303
    with app.app_context():
        found = get_session().get(Certificate, issued)
        assert found is not None
        assert found.revocation_reason == "key_compromise"


def test_the_other_certificates_of_the_key_are_offered(app: Flask) -> None:
    numbers = [file_request(app, "sam", CSR) for _ in range(2)]
    for number in numbers:
        assert approve(app, number, "rita")
    run_signer(app)
    first, second = (certificate_of(app, n).id for n in numbers)
    _revoke(app, first, "key_compromise")
    page = _rita(app).get(f"/ra/certificates/{first}").get_data(as_text=True)
    assert f"/ra/certificates/{second}" in page


def _issued(app: Flask, count: int = 1) -> list[int]:
    numbers = [file_request(app, "sam", CSR) for _ in range(count)]
    for number in numbers:
        assert approve(app, number, "rita")
    run_signer(app)
    return [certificate_of(app, n).id for n in numbers]


def _listed(app: Flask) -> int:
    with app.app_context():
        return get_session().query(CompromisedKey).count()


def test_reporting_a_valid_certificate_asks_to_revoke_it(app: Flask) -> None:
    (number,) = _issued(app)
    answer = _rita(app).post(f"/ra/certificates/{number}/key-compromise")
    assert answer.status_code == 409
    assert "revoke it, for a key compromise" in answer.get_data(as_text=True)
    assert _listed(app) == 0


def test_a_report_changes_the_reason_and_the_ocsp_answers(app: Flask) -> None:
    (number,) = _issued(app)
    _revoke(app, number, "superseded")
    # An answer made before, with the former reason.
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text(
                "INSERT INTO ocsp_responses (certificate_id, hash, status, this_update, "
                "next_update, response) VALUES (:n, 'sha1', 'revoked', now(), "
                "now() + interval '1 day', '\\x00')"
            ),
            {"n": number},
        )
    rita = _rita(app)
    assert rita.post(f"/ra/certificates/{number}/key-compromise").status_code == 303
    with app.app_context():
        session = get_session()
        found = session.get(Certificate, number)
        assert found is not None
        assert found.revoked_by == "rita"
        assert session.query(OCSPResponse).filter_by(certificate_id=number).count() == 0
        (entry,) = session.execute(
            text("SELECT details FROM audit_entries WHERE action = 'certificate.key-compromise'")
        ).all()
        assert entry[0]["reason_before"] == "superseded"
    assert _listed(app) == 1
    # Once is enough.
    assert rita.post(f"/ra/certificates/{number}/key-compromise").status_code == 409
    # A request for the key is refused when filed.
    with pytest.raises(Exception, match="compromised"):
        file_request(app, "sam", CSR)


def test_an_expired_certificate_key_can_be_reported(app: Flask) -> None:
    (number,) = _issued(app)
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text("ALTER TABLE certificates DISABLE TRIGGER certificates_guard"))
        connection.execute(
            text("UPDATE certificates SET not_after = now() - interval '1 day' WHERE id = :n"),
            {"n": number},
        )
        connection.execute(text("ALTER TABLE certificates ENABLE TRIGGER certificates_guard"))
    assert _rita(app).post(f"/ra/certificates/{number}/key-compromise").status_code == 303
    with app.app_context():
        found = get_session().get(Certificate, number)
        assert found is not None
        assert found.revoked_at is None
    assert _listed(app) == 1


def test_the_other_certificates_are_revoked_on_request(app: Flask) -> None:
    first, second, third = _issued(app, 3)
    _revoke(app, first, "key_compromise")
    rita = _rita(app)
    answer = rita.post(f"/ra/certificates/{first}/same-key/revoke")
    assert answer.status_code == 303
    with app.app_context():
        session = get_session()
        for number in (second, third):
            found = session.get(Certificate, number)
            assert found is not None
            assert found.revocation_reason == "key_compromise"
    page = rita.get(f"/ra/certificates/{first}").get_data(as_text=True)
    assert "No other valid certificate under your profiles has this key." in page


def test_the_other_certificates_need_a_reported_key(app: Flask) -> None:
    first, _second = _issued(app, 2)
    _revoke(app, first, "superseded")
    assert _rita(app).post(f"/ra/certificates/{first}/same-key/revoke").status_code == 409


def test_only_a_reason_becoming_a_key_compromise_changes(app: Flask) -> None:
    (number,) = _issued(app)
    _revoke(app, number, "superseded")
    for statement in (
        "UPDATE certificates SET revocation_reason = 'unspecified' WHERE id = :n",
        "UPDATE certificates SET revocation_reason = 'key_compromise', revoked_by = 'x' "
        "WHERE id = :n",
        "UPDATE certificates SET revocation_reason = 'key_compromise', "
        "revoked_at = now() - interval '1 day' WHERE id = :n",
    ):
        with (
            app.app_context(),
            pytest.raises(ProgrammingError, match="cannot be changed"),
            get_engine().begin() as connection,
        ):
            connection.execute(text(statement), {"n": number})
    _revoke_reason = "UPDATE certificates SET revocation_reason = 'key_compromise' WHERE id = :n"
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text(_revoke_reason), {"n": number})
    with (
        app.app_context(),
        pytest.raises(ProgrammingError, match="cannot be changed"),
        get_engine().begin() as connection,
    ):
        connection.execute(
            text("UPDATE certificates SET revocation_reason = 'superseded' WHERE id = :n"),
            {"n": number},
        )
