# SPDX-License-Identifier: GPL-3.0-or-later
"""The administrators' switch over self-approval, which wins over the profiles."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from flask import Flask
from sqlalchemy import select

from aineca import registration, settings
from aineca.db import get_session
from aineca.models.audit import AuditEntry
from aineca.models.ra import CertificateRequest
from aineca.profiles import ProfileError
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
