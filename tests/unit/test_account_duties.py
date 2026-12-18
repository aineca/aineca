# SPDX-License-Identifier: GPL-3.0-or-later
"""An officer's role taken away takes their profiles; a reset is confirmed, never in vain."""

from __future__ import annotations

import contextlib
import re
import threading
from collections.abc import Iterator
from typing import Any

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select

from aineca import officers, registration
from aineca.auth import accounts
from aineca.db import get_session
from aineca.models.audit import AuditEntry
from aineca.models.pki import Profile
from aineca.models.ra import CertificateRequest, OfficerEverywhere
from aineca.signer import service
from tests.conftest import api_headers, sign_in
from tests.registration import (
    SignerStore,
    add_profile,
    allow,
    attach_everywhere,
    file_request,
    install,
    make_csr,
    rule,
    signer_store,
)

pytestmark = pytest.mark.services


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SignerStore]:
    with signer_store(tmp_path_factory.mktemp("signer") / "store") as made:
        yield made


@pytest.fixture
def app(db_app: Flask, keys: SignerStore) -> Iterator[Flask]:
    db_app.config["WTF_CSRF_ENABLED"] = False
    install(db_app, keys)
    add_profile(db_app)
    sign_in(db_app, db_app.test_client(), "rita", ("ra",))
    sign_in(db_app, db_app.test_client(), "otto", ("ra",))
    rule(db_app, "web", 1, ["rita", "otto"])
    yield db_app
    service.detach()


def _client(app: Flask, username: str, *roles: str) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, username, roles)
    return client


def _roles(app: Flask, username: str, roles: list[str]) -> None:
    with app.app_context():
        session = get_session()
        user = accounts.find(session, username)
        assert user is not None
        accounts.update(session, user, actor="ada", acting_user=None, roles=roles)
        session.commit()


def test_giving_the_officer_role_back_attaches_to_nothing(app: Flask) -> None:
    _roles(app, "rita", [])
    _roles(app, "rita", ["ra"])
    with app.app_context():
        session = get_session()
        profile = session.query(Profile).one()
        names = {o.username for o in officers.attached(session, profile)}
    assert "rita" not in names
    assert "otto" in names


def test_disabling_alone_keeps_the_profiles(app: Flask) -> None:
    with app.app_context():
        session = get_session()
        rita = accounts.find(session, "rita")
        assert rita is not None
        accounts.update(session, rita, actor="ada", acting_user=None, active=False)
        accounts.update(session, rita, actor="ada", acting_user=None, active=True)
        session.commit()
        profile = session.query(Profile).one()
        assert "rita" in {o.username for o in officers.attached(session, profile)}


def test_a_former_officer_no_longer_decides_on_open_requests(app: Flask) -> None:
    sign_in(app, app.test_client(), "sam", ("subscriber",))
    allow(app, "sam", ["web"])
    number = file_request(app, "sam", make_csr("www.example.org", ["www.example.org"]))
    _roles(app, "rita", [])
    _roles(app, "rita", ["ra"])
    with app.app_context():
        session = get_session()
        request = session.get(CertificateRequest, number)
        rita = accounts.find(session, "rita")
        otto = accounts.find(session, "otto")
        assert request is not None
        assert rita is not None
        assert otto is not None
        assert not registration.decides(session, request, rita)
        assert registration.decides(session, request, otto)
        entry = session.scalars(
            select(AuditEntry)
            .where(AuditEntry.action == "user.update")
            .order_by(AuditEntry.seq.desc())
            .offset(1)
        ).first()
        assert entry is not None
        assert entry.details["officer_of"]["requests"] == [number]


def test_the_detachment_is_audited_and_shown(app: Flask) -> None:
    attach_everywhere(app, "otto")
    ada = _client(app, "ada", "admin")
    page = ada.post("/admin/users/otto", data={"display_name": "", "email": "", "active": "1"})
    assert page.status_code == 200
    assert "no longer decides on the profiles" in page.get_data(as_text=True)
    with app.app_context():
        session = get_session()
        entry = session.scalars(
            select(AuditEntry)
            .where(AuditEntry.action == "user.update")
            .order_by(AuditEntry.seq.desc())
        ).first()
        assert entry is not None
        assert entry.details["officer_of"] == {"profiles": ["web"], "every_profile": True}
        otto = accounts.find(session, "otto")
        assert otto is not None
        assert session.get(OfficerEverywhere, otto.id) is None


def test_a_disabled_account_is_reset_and_its_link_waits(app: Flask) -> None:
    sign_in(app, app.test_client(), "dora", ("subscriber",))
    with app.app_context():
        session = get_session()
        dora = accounts.find(session, "dora")
        assert dora is not None
        accounts.update(session, dora, actor="ada", acting_user=None, active=False)
        session.commit()
    ada = _client(app, "ada", "admin")
    assert "will open only once you enable it" in ada.get("/admin/users/dora").get_data(
        as_text=True
    )
    page = ada.post("/admin/users/dora/reset", data={"confirm": "1"}).get_data(as_text=True)
    assert "the link opens only once you enable it" in page
    link = re.search(r"/setup/[A-Za-z0-9_-]+", page)
    assert link is not None
    assert app.test_client().get(link.group()).status_code == 404
    with app.app_context():
        session = get_session()
        dora = accounts.find(session, "dora")
        assert dora is not None
        assert dora.tokens == []
        accounts.update(session, dora, actor="ada", acting_user=None, active=True)
        session.commit()
    assert app.test_client().get(link.group()).status_code == 200
    headers = api_headers(app, "robot")
    assert (
        app.test_client()
        .post("/api/v1/users/dora/reset", headers=headers, content_type="application/json")
        .status_code
        == 200
    )
    assert app.test_cli_runner().invoke(args=["user", "reset", "dora"]).exit_code == 0


def test_a_reset_is_confirmed(app: Flask) -> None:
    sign_in(app, app.test_client(), "eva", ("subscriber",))
    ada = _client(app, "ada", "admin")
    assert ada.post("/admin/users/eva/reset").status_code == 400
    page = ada.post("/admin/users/eva/reset", data={"confirm": "1"})
    assert page.status_code == 200
    assert "/setup/" in page.get_data(as_text=True)


def test_an_officer_not_in_charge_learns_nothing_more(app: Flask) -> None:
    sign_in(app, app.test_client(), "sam", ("subscriber",))
    allow(app, "sam", ["web"])
    # An account with another role is an administrator's to reset.
    sign_in(app, app.test_client(), "mixed", ("subscriber", "ca"))
    allow(app, "mixed", ["web"])
    rita = _client(app, "rita", "ra")
    assert rita.post("/ra/subscribers/mixed/reset").status_code == 403
    assert rita.post("/ra/subscribers/sam/reset").status_code == 400
    assert rita.post("/ra/subscribers/sam/reset", data={"confirm": "1"}).status_code == 200


def test_a_link_no_longer_valid_says_so(app: Flask) -> None:
    page = app.test_client().get("/setup/not-a-secret")
    assert page.status_code == 404
    assert "Link no longer valid" in page.get_data(as_text=True)


def test_two_administrators_changed_at_once_wait_for_each_other(
    app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each holds its own row before counting: they must not each wait for the other."""
    for name in ("ada", "bea"):
        sign_in(app, app.test_client(), name, ("admin",))
    both = threading.Barrier(2)
    lock = accounts._lock

    def lock_then_wait(session: Any, user: Any) -> None:
        lock(session, user)
        with contextlib.suppress(threading.BrokenBarrierError):
            both.wait(2)

    monkeypatch.setattr(accounts, "_lock", lock_then_wait)
    outcomes: list[str] = []

    def disable(name: str) -> None:
        with app.app_context():
            session = get_session()
            user = accounts.find(session, name)
            assert user is not None
            try:
                accounts.update(session, user, actor="test", acting_user=None, active=False)
                session.commit()
                outcomes.append("done")
            except accounts.AccountError as exc:
                session.rollback()
                outcomes.append(exc.code)
            except Exception as exc:  # noqa: BLE001 - what the test looks for
                session.rollback()
                outcomes.append(type(exc).__name__)

    threads = [threading.Thread(target=disable, args=(name,)) for name in ("ada", "bea")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert sorted(outcomes) == ["done", "last-admin"]
