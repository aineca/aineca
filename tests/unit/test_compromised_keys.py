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
from aineca.profiles import ProfileError
from aineca.signer import service
from tests.conftest import sign_in
from tests.registration import (
    LOOKUP_INDEXES,
    SignerStore,
    add_profile,
    allow,
    approve,
    attach_everywhere,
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
        assert "compromised" in request.failure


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
    numbers = [file_request(app, "sam", CSR, comment=f"copy {n}") for n in range(2)]
    for number in numbers:
        assert approve(app, number, "rita")
    run_signer(app)
    first, second = (certificate_of(app, n).id for n in numbers)
    _revoke(app, first, "key_compromise")
    page = _rita(app).get(f"/ra/certificates/{first}").get_data(as_text=True)
    assert f"/ra/certificates/{second}" in page


def _issued(app: Flask, count: int = 1) -> list[int]:
    # Told apart by their comments, so that each one is filed.
    numbers = [file_request(app, "sam", CSR, comment=f"copy {n}") for n in range(count)]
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
        # Still served, for an hour at most, and due for the signer.
        (kept,) = session.query(OCSPResponse).filter_by(certificate_id=number).all()
        assert kept.status == "revoked"
        assert kept.next_update <= session.scalar(text("SELECT now() + interval '1 hour'"))
        (entry,) = session.execute(
            text("SELECT details FROM audit_entries WHERE action = 'certificate.key-compromise'")
        ).all()
        assert entry[0]["reason_before"] == "superseded"
    assert _listed(app) == 1
    # Once is enough.
    assert rita.post(f"/ra/certificates/{number}/key-compromise").status_code == 409
    # A request for the key is refused when filed.
    with pytest.raises(ProfileError) as refused:
        file_request(app, "sam", CSR)
    assert [p.code for p in refused.value.problems] == ["compromised"]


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


def test_another_revoked_certificate_of_the_key_changes_its_reason(app: Flask) -> None:
    first, second = _issued(app, 2)
    _revoke(app, second, "superseded")
    _revoke(app, first, "key_compromise")
    rita = _rita(app)
    assert "Report the key as compromised" in rita.get(f"/ra/certificates/{second}").get_data(
        as_text=True
    )
    assert rita.post(f"/ra/certificates/{second}/key-compromise").status_code == 303
    with app.app_context():
        found = get_session().get(Certificate, second)
        assert found is not None
        assert found.revocation_reason == "key_compromise"


def test_officers_of_other_profiles_are_alerted(app: Flask) -> None:
    add_profile(app, "mail")
    allow(app, "sam", ["web", "mail"])
    sign_in(app, app.test_client(), "pia", ("ra",))
    sign_in(app, app.test_client(), "wendy", ("ra",))
    rule(app, "mail", 1, ["pia"])
    rule(app, "web", 1, ["wendy"])
    web = file_request(app, "sam", CSR)
    mail = file_request(app, "sam", CSR, profile="mail")
    for number in (web, mail):
        assert approve(app, number, "rita")
    run_signer(app)
    in_web, in_mail = certificate_of(app, web).id, certificate_of(app, mail).id
    pia, wendy = app.test_client(), app.test_client()
    sign_in(app, pia, "pia", ("ra",))
    sign_in(app, wendy, "wendy", ("ra",))
    assert (
        pia.post(
            f"/ra/certificates/{in_mail}/revoke", data={"reason": "key_compromise"}
        ).status_code
        == 303
    )
    page = pia.get(f"/ra/certificates/{in_mail}").get_data(as_text=True)
    assert "One more valid certificate of this key is under a profile" in page
    assert f"/ra/certificates/{in_web}" not in page
    # Not hers to act on.
    assert pia.post(f"/ra/certificates/{in_web}/key-compromise").status_code == 404
    assert pia.post(f"/ra/certificates/{in_web}/same-key/revoke").status_code == 404
    # Its officers see it first thing.
    home = wendy.get("/ra/").get_data(as_text=True)
    assert "Certificates to revoke" in home
    assert f"/ra/certificates/{in_web}" in home
    assert "Certificates to revoke" not in pia.get("/ra/").get_data(as_text=True)


def test_the_upgrade_lists_the_keys_revoked_already(app: Flask) -> None:
    first, _second = _issued(app, 2)
    _revoke(app, first, "key_compromise")
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text("DROP TABLE compromised_keys"))
        connection.execute(text("ALTER TABLE profiles DROP COLUMN self_approval"))
        connection.execute(text("DROP TABLE proposals"))
        connection.execute(
            text("ALTER TABLE certificate_authorities DROP COLUMN revoked_through_id")
        )
        connection.execute(text("DROP TABLE certificate_challenges"))
        connection.execute(text("DROP TABLE audit_personal_values"))
        connection.execute(text("DROP TABLE api_token_names"))
        connection.execute(text("DROP INDEX uq_users_confirmed_email"))
        connection.execute(text("DROP INDEX " + ", ".join(LOOKUP_INDEXES)))
        connection.execute(text("DROP TABLE audit_verifications"))
        connection.execute(
            text("ALTER TABLE users DROP COLUMN setup_by_mail, DROP COLUMN setup_by_hand")
        )
        connection.execute(text("DROP TABLE request_messages"))
        connection.execute(text("ALTER TABLE certificate_requests DROP COLUMN closed_at"))
        connection.execute(text("DROP FUNCTION aineca_ca_guard() CASCADE"))
        connection.execute(text("DROP FUNCTION aineca_crl_guard() CASCADE"))
        connection.execute(
            text("ALTER TABLE email_confirmations DROP COLUMN purpose, DROP COLUMN actor")
        )
        connection.execute(text("UPDATE alembic_version SET version_num = '0016'"))
    result = app.test_cli_runner().invoke(args=["db", "upgrade"])
    assert result.exit_code == 0, result.output
    with app.app_context():
        (listed,) = get_session().query(CompromisedKey).all()
        assert (listed.certificate_id, listed.reported_by) == (first, "rita")
