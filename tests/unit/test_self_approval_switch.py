# SPDX-License-Identifier: GPL-3.0-or-later
"""The administrators' switch over self-approval, which wins over the profiles."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from flask import Flask
from sqlalchemy import select, text

from aineca import registration, settings
from aineca.db import get_engine, get_session
from aineca.models.audit import AuditEntry
from aineca.models.pki import Profile
from aineca.models.ra import CertificateRequest
from aineca.profiles import ProfileError
from aineca.signer import service
from tests.conftest import api_headers, sign_in
from tests.registration import (
    LOOKUP_INDEXES,
    SignerStore,
    add_profile,
    allow,
    approve,
    attach_everywhere,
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
    sign_in(db_app, db_app.test_client(), "both", ("ra", "subscriber"))
    attach_everywhere(db_app, "both")
    add_profile(db_app)
    add_profile(db_app, "lax", self_approval=True)
    allow(db_app, "both", ["lax"])
    yield db_app
    service.detach()


def _switch(app: Flask, value: bool) -> None:
    with app.app_context():
        settings.change(get_session(), actor="tests", key=settings.SELF_APPROVAL, value=value)
        get_session().commit()


def _status(app: Flask, number: int) -> str:
    with app.app_context():
        found = get_session().get(CertificateRequest, number)
        assert found is not None
        return found.status


def test_off_by_default() -> None:
    assert settings.DEFAULTS[settings.SELF_APPROVAL] is False


def test_off_no_profile_lets_an_officer_alone_approve(app: Flask) -> None:
    _switch(app, False)
    with pytest.raises(ProfileError) as refused:
        file_request(app, "both", CSR, "lax")
    assert "no-officers" in [p.code for p in refused.value.problems]


def test_turned_off_after_filing_the_approval_is_refused(app: Flask) -> None:
    number = file_request(app, "both", CSR, "lax")
    _switch(app, False)
    with pytest.raises(registration.RegistrationError) as refused:
        approve(app, number, "both")
    assert refused.value.code == "self-approval"
    _switch(app, True)
    assert approve(app, number, "both")
    run_signer(app)
    assert _status(app, number) == "issued"


def test_the_signer_checks_the_switch_again(app: Flask) -> None:
    number = file_request(app, "both", CSR, "lax")
    assert approve(app, number, "both")
    _switch(app, False)
    run_signer(app)
    assert _status(app, number) == "failed"
    with app.app_context():
        found = get_session().get(CertificateRequest, number)
        assert found is not None
        assert "administrators no longer allow" in (found.failure or "")
    # Turned on again, the officer approves it again and it is issued.
    _switch(app, True)
    assert approve(app, number, "both")
    run_signer(app)
    assert _status(app, number) == "issued"


def test_administrators_turn_it_and_it_is_audited(app: Flask) -> None:
    officer = app.test_client()
    sign_in(app, officer, "carl", ("ca", "ra"))
    assert officer.post("/admin/settings/self-approval", data={}).status_code == 403
    admin = app.test_client()
    sign_in(app, admin, "root", ("admin",))
    page = admin.get("/admin/settings").get_data(as_text=True)
    assert 'id="self_approval"' in page
    assert admin.post("/admin/settings/self-approval", data={}).status_code == 303
    with app.app_context():
        assert settings.self_approval(get_session()) is False
        entry = (
            get_session()
            .scalars(
                select(AuditEntry)
                .where(AuditEntry.target == "setting:self_approval")
                .order_by(AuditEntry.seq.desc())
            )
            .first()
        )
        assert entry is not None
        assert entry.actor == "root"
        assert entry.details == {"before": True, "after": False}
    profile = officer.get("/ca/profiles/lax").get_data(as_text=True)
    assert "administrators do not allow it" in profile


def test_the_api_reads_and_turns_it(app: Flask) -> None:
    client, headers = app.test_client(), api_headers(app, "root", ("admin",))
    found = client.get("/api/v1/settings", headers=headers)
    assert found.status_code == 200
    assert found.get_json()["self_approval"] is True
    changed = client.patch("/api/v1/settings", json={"self_approval": False}, headers=headers)
    assert changed.status_code == 200
    assert changed.get_json()["self_approval"] is False
    refused = client.patch("/api/v1/settings", json={"self_approval": "maybe"}, headers=headers)
    assert refused.status_code == 422


def test_an_upgrade_carries_the_current_version_over(app: Flask) -> None:
    """Older versions keep it as history; the profile takes the current one's."""
    with app.app_context(), get_engine().begin() as connection:
        # As an older release wrote them: versions cannot change otherwise.
        connection.execute(text("ALTER TABLE profile_versions DISABLE TRIGGER USER"))
        connection.execute(
            text(
                "UPDATE profile_versions SET content = content || '{\"self_approval\": true}' "
                "WHERE profile_id = (SELECT id FROM profiles WHERE name = 'lax')"
            )
        )
        # An older version allowed it, the current one no longer does.
        connection.execute(
            text(
                "INSERT INTO profile_versions (profile_id, number, content, author) "
                "SELECT profile_id, 2, content || '{\"self_approval\": false}', author "
                "FROM profile_versions WHERE profile_id = (SELECT id FROM profiles "
                "WHERE name = 'web') AND number = 1"
            )
        )
        connection.execute(
            text(
                "UPDATE profile_versions SET content = content || '{\"self_approval\": true}' "
                "WHERE number = 1 AND profile_id = (SELECT id FROM profiles WHERE name = 'web')"
            )
        )
        connection.execute(text("UPDATE profiles SET version = 2 WHERE name = 'web'"))
        connection.execute(text("ALTER TABLE profile_versions ENABLE TRIGGER USER"))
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
        connection.execute(text("UPDATE alembic_version SET version_num = '0017'"))
    result = app.test_cli_runner().invoke(args=["db", "upgrade"])
    assert result.exit_code == 0, result.output
    with app.app_context():
        found = {p.name: p.self_approval for p in get_session().scalars(select(Profile)).all()}
    assert found["lax"] is True
    assert not any(value for name, value in found.items() if name != "lax")
