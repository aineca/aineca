# SPDX-License-Identifier: GPL-3.0-or-later
"""Who an approval stands for, and for how long (ADR 0037).

An officer who opened an account approves as its owner for a while, alone
under one approval, beside another officer under several; an officer
disabled or reset, or a subscriber disabled, no longer stands for a request;
a request can be withdrawn until it is signed.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from typing import Any

import pytest
from flask import Flask
from sqlalchemy import text

from aineca import registration, settings, subscribers
from aineca.auth import accounts
from aineca.db import get_engine, get_session
from aineca.models.ra import Certificate, CertificateRequest
from aineca.signer import jobs, service
from tests.conftest import sign_in
from tests.registration import (
    SignerStore,
    add_profile,
    allow,
    approve,
    attach_everywhere,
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
    db_app.config["WTF_CSRF_ENABLED"] = False  # the pages' own tests check it
    install(db_app, keys)
    add_profile(db_app)
    sign_in(db_app, db_app.test_client(), "sam", ("subscriber",))
    sign_in(db_app, db_app.test_client(), "rita", ("ra",))
    sign_in(db_app, db_app.test_client(), "oscar", ("ra",))
    attach_everywhere(db_app, "rita")
    attach_everywhere(db_app, "oscar")
    allow(db_app, "sam", ["web"])
    yield db_app
    service.detach()


def _sql(app: Flask, statement: str, **values: Any) -> None:
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text(statement), values)


def _request(app: Flask, number: int) -> CertificateRequest:
    with app.app_context():
        request = get_session().get(CertificateRequest, number)
        assert request is not None
        return request


def _issued(app: Flask) -> int:
    with app.app_context():
        return get_session().query(Certificate).count()


def _actions(app: Flask, action: str) -> list[dict[str, Any]]:
    with app.app_context():
        found = get_session().execute(
            text("SELECT details FROM audit_entries WHERE action = :a ORDER BY seq"), {"a": action}
        )
        return [row[0] for row in found]


def _change(app: Flask, username: str, **changes: Any) -> dict[str, Any]:
    with app.app_context():
        session = get_session()
        user = accounts.find(session, username)
        assert user is not None
        done = accounts.update(session, user, actor="ada", acting_user=None, **changes)
        session.commit()
        return done


def _opened_by_rita(app: Flask, how: str = "create") -> None:
    with app.app_context():
        session = get_session()
        rita = accounts.find(session, "rita")
        if how == "create":
            subscribers.create(
                session, actor="rita", username="nina", profiles=["web"], officer=rita
            )
        else:
            nina = accounts.find(session, "nina")
            assert nina is not None
            subscribers.reset(session, nina, actor="rita", officer=rita)
        session.commit()
    sign_in(app, app.test_client(), "nina", ("subscriber",))


def _refused(app: Flask, number: int, officer: str) -> str:
    with pytest.raises(registration.RegistrationError) as caught:
        approve(app, number, officer)
    return caught.value.code


def _signer_refuses(app: Flask, number: int, why: str) -> None:
    with app.app_context(), pytest.raises(jobs.IssuanceError, match=why):
        jobs.issue_certificate(number)
    assert _request(app, number).status == "failed"
    assert _issued(app) == 0


# An account an officer opened ----------------------------------------------------------


def test_an_officer_does_not_approve_alone_an_account_they_created(app: Flask) -> None:
    _opened_by_rita(app)
    number = file_request(app, "nina", CSR)
    assert _refused(app, number, "rita") == "opened-account"
    page = app.test_client()
    sign_in(app, page, "rita", ("ra",))
    assert "less than 14 days ago" in page.get(f"/ra/requests/{number}").get_data(as_text=True)
    # Another officer may.
    assert approve(app, number, "oscar")
    assert _actions(app, "request.approve")[-1]["opened_account"] is False


def test_a_reset_counts_as_opening_the_account(app: Flask) -> None:
    sign_in(app, app.test_client(), "nina", ("subscriber",))
    allow(app, "nina", ["web"])
    _opened_by_rita(app, "reset")
    number = file_request(app, "nina", CSR)
    assert _refused(app, number, "rita") == "opened-account"


def test_fourteen_days_later_the_officer_approves_again(app: Flask) -> None:
    _opened_by_rita(app)
    _sql(app, "UPDATE account_openings SET at = now() - interval '14 days 1 minute'")
    number = file_request(app, "nina", CSR)
    assert approve(app, number, "rita")
    run_signer(app)
    assert _request(app, number).status == "issued"


def test_the_signer_counts_an_opener_as_the_requester(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    # Opened a day before the approval, as if the web tier had missed it.
    _sql(
        app,
        "INSERT INTO account_openings (user_id, opened_by_id, at) SELECT s.id, r.id, "
        "(SELECT created FROM request_approvals WHERE request_id = :n) - interval '1 day' "
        "FROM users s, users r WHERE s.username = 'sam' AND r.username = 'rita'",
        n=number,
    )
    _signer_refuses(app, number, "approved their own request")


def test_an_opening_after_the_approval_does_not_count(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    with app.app_context():
        session = get_session()
        sam, rita = accounts.find(session, "sam"), accounts.find(session, "rita")
        assert sam is not None
        accounts.reset(session, sam, actor="rita", opened_by=rita)
        session.commit()
    run_signer(app)
    assert _issued(app) == 1


def _two_approvals(app: Flask) -> None:
    _sql(app, "UPDATE profiles SET approvals = 2")


def _opened_by_oscar_too(app: Flask) -> None:
    with app.app_context():
        session = get_session()
        oscar, nina = accounts.find(session, "oscar"), accounts.find(session, "nina")
        assert nina is not None
        subscribers.reset(session, nina, actor="oscar", officer=oscar)
        session.commit()
    sign_in(app, app.test_client(), "nina", ("subscriber",))


def test_under_two_approvals_the_opener_approves_first_beside_another(app: Flask) -> None:
    _opened_by_rita(app)
    _two_approvals(app)
    number = file_request(app, "nina", CSR)
    assert not approve(app, number, "rita")
    assert _actions(app, "request.approve")[-1]["opened_account"] is True
    assert approve(app, number, "oscar")
    run_signer(app)
    assert _request(app, number).status == "issued"
    assert not _request(app, number).self_approved


def test_under_two_approvals_the_opener_approves_last_beside_another(app: Flask) -> None:
    _opened_by_rita(app)
    _two_approvals(app)
    number = file_request(app, "nina", CSR)
    page = app.test_client()
    sign_in(app, page, "rita", ("ra",))
    assert "you may be one of its approvers" in page.get(f"/ra/requests/{number}").get_data(
        as_text=True
    )
    assert not approve(app, number, "oscar")
    assert "beside the registration officer who did not" in page.get(
        f"/ra/requests/{number}"
    ).get_data(as_text=True)
    assert approve(app, number, "rita")
    run_signer(app)
    assert _request(app, number).status == "issued"


def test_two_openers_never_approve_without_another_officer(app: Flask) -> None:
    sign_in(app, app.test_client(), "pia", ("ra",))
    attach_everywhere(app, "pia")
    _opened_by_rita(app)
    _opened_by_oscar_too(app)
    _two_approvals(app)
    number = file_request(app, "nina", CSR)
    assert not approve(app, number, "rita")
    assert _refused(app, number, "oscar") == "opened-only"
    page = app.test_client()
    sign_in(app, page, "oscar", ("ra",))
    assert "a registration officer who did not must approve it" in page.get(
        f"/ra/requests/{number}"
    ).get_data(as_text=True)
    assert approve(app, number, "pia")
    run_signer(app)
    assert _request(app, number).status == "issued"


def test_the_opener_approves_alone_where_self_approval_is_allowed(app: Flask) -> None:
    _opened_by_rita(app)
    with app.app_context():
        settings.put(get_session(), settings.SELF_APPROVAL, True)
        get_session().commit()
    rule(app, "web", 1, [], self_approval=True)
    number = file_request(app, "nina", CSR)
    assert approve(app, number, "rita")
    entry = _actions(app, "request.approve")[-1]
    assert (entry["self_approved"], entry["opened_account"]) == (True, True)
    run_signer(app)
    assert _request(app, number).status == "issued"
    assert _request(app, number).self_approved


def test_an_officer_opens_the_account_after_approving(app: Flask) -> None:
    """Each approver counts as an opener at the time of their own approval."""
    _opened_by_rita(app)
    _two_approvals(app)
    number = file_request(app, "nina", CSR)
    assert not approve(app, number, "oscar")
    _opened_by_oscar_too(app)
    assert approve(app, number, "rita")
    run_signer(app)
    assert _request(app, number).status == "issued"


def test_the_opener_never_approves_alone_under_one_approval(app: Flask) -> None:
    _opened_by_rita(app)
    number = file_request(app, "nina", CSR)
    assert _refused(app, number, "rita") == "opened-account"


def test_the_requester_never_approves_under_two_approvals(app: Flask) -> None:
    sign_in(app, app.test_client(), "rita", ("ra", "subscriber"))
    allow(app, "rita", ["web"])
    sign_in(app, app.test_client(), "pia", ("ra",))
    attach_everywhere(app, "pia")
    _two_approvals(app)
    number = file_request(app, "rita", CSR)
    assert _refused(app, number, "rita") == "self-approval"


def test_the_signer_wants_an_officer_who_did_not_open_the_account(app: Flask) -> None:
    _two_approvals(app)
    number = file_request(app, "sam", CSR)
    assert not approve(app, number, "rita")
    assert approve(app, number, "oscar")
    # Both opened it a day before their approval, as if the web tier had missed it.
    _sql(
        app,
        "INSERT INTO account_openings (user_id, opened_by_id, at) SELECT s.id, a.officer_id, "
        "a.created - interval '1 day' FROM users s, request_approvals a "
        "WHERE s.username = 'sam' AND a.request_id = :n",
        n=number,
    )
    _signer_refuses(app, number, "an officer who did not must approve it")


def test_the_signer_takes_an_opener_beside_another_officer(app: Flask) -> None:
    _two_approvals(app)
    number = file_request(app, "sam", CSR)
    assert not approve(app, number, "rita")
    assert approve(app, number, "oscar")
    _sql(
        app,
        "INSERT INTO account_openings (user_id, opened_by_id, at) SELECT s.id, r.id, "
        "(SELECT min(created) FROM request_approvals WHERE request_id = :n) - interval '1 day' "
        "FROM users s, users r WHERE s.username = 'sam' AND r.username = 'rita'",
        n=number,
    )
    run_signer(app)
    assert _issued(app) == 1


# An officer reset ----------------------------------------------------------------------


def _reset(app: Flask, username: str) -> None:
    with app.app_context():
        session = get_session()
        user = accounts.find(session, username)
        assert user is not None
        accounts.reset(session, user, actor="ada")
        session.commit()


def test_a_reset_officer_approval_no_longer_counts(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    _reset(app, "rita")
    request = _request(app, number)
    assert (request.status, request.round, request.decided_by_id) == ("pending", 2, None)
    assert _actions(app, "user.reset")[-1]["requests_sent_back"] == [number]
    run_signer(app)
    assert _issued(app) == 0
    assert approve(app, number, "oscar")
    run_signer(app)
    assert _issued(app) == 1


def test_a_reset_officer_pending_approval_goes_too(app: Flask) -> None:
    _two_approvals(app)
    number = file_request(app, "sam", CSR)
    assert not approve(app, number, "rita")
    _reset(app, "rita")
    assert _request(app, number).round == 2
    # Oscar's approval alone does not complete it.
    assert not approve(app, number, "oscar")


def test_an_approval_waits_for_a_reset_under_way(app: Flask) -> None:
    """A reset not yet committed is waited for, then refuses the approval."""
    number = file_request(app, "sam", CSR)
    caught: list[str] = []

    def approving() -> None:
        try:
            approve(app, number, "rita")
        except registration.RegistrationError as exc:
            caught.append(exc.code)

    with app.app_context(), get_engine().connect() as resetting:
        resetting.execute(text("SELECT id FROM users WHERE username = 'rita' FOR UPDATE"))
        thread = threading.Thread(target=approving)
        thread.start()
        thread.join(1)
        assert thread.is_alive(), "the approval waits for the account"
        resetting.execute(
            text("UPDATE users SET setup_hash = sha256('new link') WHERE username = 'rita'")
        )
        resetting.commit()
        thread.join(30)
    assert caught == ["not-officer"]
    assert _request(app, number).status == "pending"


def test_resetting_anyone_else_sends_nothing_back(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    _reset(app, "oscar")
    _reset(app, "sam")
    assert "requests_sent_back" not in _actions(app, "user.reset")[-1]
    assert _request(app, number).status == "approved"


# An officer or a subscriber disabled ---------------------------------------------------


def test_a_disabled_officer_approval_no_longer_counts(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    done = _change(app, "rita", active=False)
    assert done["requests_sent_back"] == [number]
    request = _request(app, number)
    assert (request.status, request.round, request.decided_by_id) == ("pending", 2, None)
    assert _actions(app, "request.start-over")[-1] == {"account": "rita", "round": 2}
    run_signer(app)
    assert _issued(app) == 0
    # Everyone approves again; the officer who stays does.
    assert approve(app, number, "oscar")
    run_signer(app)
    assert _issued(app) == 1


def test_an_officer_who_loses_the_role_no_longer_counts(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    assert _change(app, "rita", roles=["auditor"])["requests_sent_back"] == [number]
    assert _request(app, number).status == "pending"


def test_a_pending_approval_of_a_disabled_officer_goes_too(app: Flask) -> None:
    _sql(app, "UPDATE certificate_requests SET approvals_required = 2")
    _sql(app, "UPDATE profiles SET approvals = 2")
    number = file_request(app, "sam", CSR)
    assert not approve(app, number, "rita")
    assert _change(app, "rita", active=False)["requests_sent_back"] == [number]
    assert _request(app, number).round == 2


def test_a_disabled_subscriber_partial_approvals_go_too(app: Flask) -> None:
    _sql(app, "UPDATE profiles SET approvals = 2")
    number = file_request(app, "sam", CSR)
    _sql(app, "UPDATE certificate_requests SET approvals_required = 2")
    assert not approve(app, number, "rita")
    assert _change(app, "sam", active=False)["requests_sent_back"] == [number]
    _change(app, "sam", active=True)
    # Re-enabled, the request needs both approvals again.
    assert not approve(app, number, "oscar")
    assert _request(app, number).status == "pending"


def test_a_disabled_officer_cannot_approve_meanwhile(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    _sql(app, "UPDATE users SET active = false WHERE username = 'rita'")
    assert _refused(app, number, "rita") == "not-officer"


def test_other_changes_send_nothing_back(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    assert "requests_sent_back" not in _change(app, "rita", display_name="Rita")
    assert "requests_sent_back" not in _change(app, "oscar", active=False)
    assert _request(app, number).status == "approved"


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ("UPDATE users SET active = false WHERE username = 'rita'", "disabled or no longer"),
        (
            "DELETE FROM user_roles WHERE role = 'ra' "
            "AND user_id = (SELECT id FROM users WHERE username = 'rita')",
            "disabled or no longer",
        ),
        ("UPDATE users SET active = false WHERE username = 'sam'", "requester's account"),
    ],
)
def test_the_signer_checks_the_accounts_again(app: Flask, change: str, why: str) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    _sql(app, change)  # behind the web tier's back
    _signer_refuses(app, number, why)


def test_a_disabled_subscriber_request_waits_again(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    assert _change(app, "sam", active=False)["requests_sent_back"] == [number]
    assert _request(app, number).status == "pending"
    run_signer(app)
    assert _issued(app) == 0


def test_the_administrator_sees_what_went_back(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    admin = app.test_client()
    sign_in(app, admin, "root", ("admin",))
    page = admin.post("/admin/users/rita", data={"roles": ["ra"]})
    assert page.status_code == 200
    assert f"Request {number}" in page.get_data(as_text=True)
    assert _request(app, number).status == "pending"


# Withdrawing ---------------------------------------------------------------------------


def test_an_approved_request_can_be_withdrawn_before_signing(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    page = app.test_client()
    sign_in(app, page, "sam", ("subscriber",))
    shown = page.get(f"/my/requests/{number}").get_data(as_text=True)
    assert "Withdraw the request" in shown
    assert page.post(f"/my/requests/{number}/cancel").status_code == 303
    run_signer(app)
    assert _request(app, number).status == "cancelled"
    assert _issued(app) == 0


def test_a_signed_request_cannot_be_withdrawn(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    run_signer(app)
    with app.app_context():
        session = get_session()
        request = session.get(CertificateRequest, number)
        assert request is not None
        with pytest.raises(registration.RegistrationError, match="issued"):
            registration.cancel(session, request, actor="sam")
