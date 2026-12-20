# SPDX-License-Identifier: GPL-3.0-or-later
"""Officers attached to profiles, and requests that several of them approve."""

from __future__ import annotations

import contextlib
import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import text

from aineca import audit, mail, officers, registration, signup, subscribers
from aineca.auth import accounts
from aineca.db import get_engine, get_session
from aineca.models.ra import CertificateRequest
from aineca.profiles import ProfileError
from aineca.profiles import store as profile_store
from aineca.signer import jobs, service
from tests.conftest import api_headers, done_code, sign_in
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
    """Profiles "web" and "other"; officers ana and bob on "web", eve on "other"."""
    db_app.config["WTF_CSRF_ENABLED"] = False
    install(db_app, keys)
    add_profile(db_app)
    add_profile(db_app, "other")
    for name in ("ana", "bob", "eve"):
        sign_in(db_app, db_app.test_client(), name, ("ra",))
    sign_in(db_app, db_app.test_client(), "sam", ("subscriber",))
    rule(db_app, "web", 1, ["ana", "bob"])
    rule(db_app, "other", 1, ["eve"])
    allow(db_app, "sam", ["web", "other"])
    yield db_app
    service.detach()


def _client(app: Flask, username: str, *roles: str) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, username, roles)
    return client


def _sql(app: Flask, statement: str, **values: Any) -> None:
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text(statement), values)


def _status(app: Flask, number: int) -> str:
    with app.app_context():
        request = get_session().get(CertificateRequest, number)
        assert request is not None
        return request.status


def _refused(app: Flask, number: int, officer: str, **more: Any) -> str:
    with pytest.raises(registration.RegistrationError) as caught:
        approve(app, number, officer, **more)
    return caught.value.code


def _rule_refused(
    app: Flask, approvals: int, names: list[str], profile: str = "web", **more: bool | None
) -> str:
    with pytest.raises(officers.OfficerError) as caught:
        rule(app, profile, approvals, names, **more)
    return caught.value.code


def _audit(app: Flask, action: str) -> list[dict[str, Any]]:
    with app.app_context():
        entries = audit.list_entries(get_session(), audit.EntryFilter(), 500)
        return [e.details for e in reversed(entries) if e.action == action]


# Who sees what -------------------------------------------------------------------------


def test_officers_only_reach_their_profiles(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    approve(app, number, "ana")
    run_signer(app)
    waiting = file_request(app, "sam", CSR)
    foreign = file_request(app, "sam", CSR, "other")
    ana, eve = _client(app, "ana", "ra"), _client(app, "eve", "ra")
    assert f"/ra/requests/{waiting}" in ana.get("/ra/").get_data(as_text=True)
    page = eve.get("/ra/?status=all").get_data(as_text=True)
    assert f"/ra/requests/{foreign}" in page
    assert f"/ra/requests/{waiting}" not in page
    assert "/ra/certificates/1" not in eve.get("/ra/certificates").get_data(as_text=True)
    for path in (f"requests/{waiting}", "certificates/1", "certificates/1/pem"):
        assert ana.get(f"/ra/{path}").status_code == 200
        assert eve.get(f"/ra/{path}").status_code == 404
    for path, data in (
        (f"requests/{waiting}/approve", {"version": "1"}),
        (f"requests/{waiting}/reject", {"reason": "no"}),
        (f"requests/{waiting}/send", {}),
        ("certificates/1/revoke", {"reason": "superseded"}),
    ):
        assert eve.post(f"/ra/{path}", data=data).status_code == 404
    # The same key was used under "web": eve is not told.
    page = eve.get(f"/ra/requests/{foreign}").get_data(as_text=True)
    assert f"/ra/requests/{waiting}" not in page
    assert _status(app, waiting) == "pending"


def test_the_api_filters_too(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    approve(app, number, "ana")
    run_signer(app)
    waiting = file_request(app, "sam", CSR)
    client = app.test_client()
    eve = {"headers": api_headers(app, "eve")}
    base = "/api/v1/registration"
    assert client.get(f"{base}/requests", **eve).get_json() == []
    assert client.get(f"{base}/certificates", **eve).get_json() == []
    for path in (f"requests/{waiting}", "certificates/1"):
        assert client.get(f"{base}/{path}", **eve).status_code == 404
    for path, body in (
        (f"requests/{waiting}/approval", {"profile_version": 1}),
        (f"requests/{waiting}/rejection", {"reason": "no"}),
        (f"requests/{number}/signing", None),
        ("certificates/1/revocation", {"reason": "superseded"}),
    ):
        assert (
            client.post(
                f"{base}/{path}", json=body, **eve, content_type="application/json"
            ).status_code
            == 404
        )
    ana = {"headers": api_headers(app, "ana")}
    assert len(client.get(f"{base}/requests", **ana).get_json()) == 2
    assert len(client.get(f"{base}/certificates", **ana).get_json()) == 1


def test_officers_grant_their_own_profiles_only(app: Flask) -> None:
    eve = _client(app, "eve", "ra")
    page = eve.get("/ra/subscribers/sam").get_data(as_text=True)
    assert 'id="profile-other"' in page
    assert 'id="profile-web"' not in page
    assert eve.post("/ra/subscribers/sam/profiles", data={"profiles": "web"}).status_code == 400
    assert eve.post("/ra/subscribers/sam/profiles", data={}).status_code == 303
    with app.app_context():
        sam = accounts.find(get_session(), "sam")
        assert sam is not None
        assert [p.name for p in subscribers.profiles_of(get_session(), sam)] == ["web"]
    headers = api_headers(app, "eve")
    client = app.test_client()
    body = {"username": "new", "profiles": ["web"]}
    assert client.post("/api/v1/subscribers", json=body, headers=headers).status_code == 422
    # None of eve's profiles is left to sam: eve no longer sees sam.
    assert client.get("/api/v1/subscribers/sam", headers=headers).status_code == 404
    shown = client.get("/api/v1/subscribers/sam", headers=api_headers(app, "ana")).get_json()
    assert shown["profiles"] == ["web"]


def test_an_officer_resets_only_subscribers_of_their_profiles(
    app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    told: list[tuple[str, tuple[object, ...]]] = []
    monkeypatch.setattr(signup, "_queue", lambda job, *args, **_k: told.append((job, args)))
    monkeypatch.setattr(mail, "ready", lambda _session: True)
    with app.app_context():
        sam = accounts.find(get_session(), "sam")
        assert sam is not None
        accounts.confirm_email(get_session(), sam, actor="sam", email="sam@example.org")
        get_session().commit()
        sam_id = sam.id
    # sam has "web" and "other": eve, of "other" only, sees sam but changes nothing.
    eve = _client(app, "eve", "ra")
    assert eve.get("/ra/subscribers/sam").status_code == 200
    assert "/ra/subscribers/sam/reset" not in eve.get("/ra/subscribers/sam").get_data(as_text=True)
    assert eve.post("/ra/subscribers/sam/reset", data={"confirm": "1"}).status_code == 403
    assert eve.post("/ra/subscribers/sam", data={"display_name": "x"}).status_code == 403
    api = app.test_client()
    eve_api = api_headers(app, "eve")
    assert (
        api.post(
            "/api/v1/subscribers/sam/reset", headers=eve_api, content_type="application/json"
        ).status_code
        == 403
    )
    assert (
        api.patch("/api/v1/subscribers/sam", json={"active": False}, headers=eve_api).status_code
        == 403
    )
    assert api.get("/api/v1/subscribers/sam", headers=eve_api).get_json()["manageable"] is False
    # An officer of no profile sees subscribers with none only.
    zoe = _client(app, "zoe", "ra")
    assert zoe.get("/ra/subscribers/sam").status_code == 404
    assert "sam" not in [
        u["username"]
        for u in api.get("/api/v1/subscribers", headers=api_headers(app, "zoe")).get_json()
    ]
    # Once sam has "other" only, eve is in charge, and sam is told.
    allow(app, "sam", ["other"])
    assert eve.post("/ra/subscribers/sam/reset", data={"confirm": "1"}).status_code == 200
    assert told == [(signup.RESET_JOB, (sam_id, "en"))]
    assert not told[1:]


def test_an_officer_without_a_profile(app: Flask) -> None:
    file_request(app, "sam", CSR)
    page = _client(app, "zoe", "ra").get("/ra/").get_data(as_text=True)
    assert "You are not attached to any certificate profile" in page
    assert "/ra/requests/" not in page


# Several approvals ---------------------------------------------------------------------


def test_two_officers_approve(app: Flask) -> None:
    rule(app, "web", 2, ["ana", "bob"])
    number = file_request(app, "sam", CSR)
    ana, bob = _client(app, "ana", "ra"), _client(app, "bob", "ra")
    response = ana.post(f"/ra/requests/{number}/approve", data={"version": "1", "reason": "Called"})
    assert response.status_code == 303
    assert done_code(ana) == "recorded"
    assert _status(app, number) == "pending"
    page = ana.get(f"/ra/requests/{number}").get_data(as_text=True)
    assert "1 of 2 approvals" in page
    assert "Another registration officer must approve it too" in page
    assert f"/ra/requests/{number}/approve" not in page
    run_signer(app)
    with app.app_context():
        assert jobs.issue_certificate(number) is None
    again = ana.post(f"/ra/requests/{number}/approve", data={"version": "1"})
    assert again.status_code == 409
    assert "You approved this request already" in again.get_data(as_text=True)
    assert "Approve and issue" in bob.get(f"/ra/requests/{number}").get_data(as_text=True)
    assert bob.post(f"/ra/requests/{number}/approve", data={"version": "1"}).status_code == 303
    assert done_code(bob) == "approved"
    run_signer(app)
    assert certificate_of(app, number)
    entries = _audit(app, "request.approve")
    assert [(e["approval"], e["approvals_required"]) for e in entries] == [(1, 2), (2, 2)]
    page = _client(app, "sam", "subscriber").get(f"/my/requests/{number}").get_data(as_text=True)
    assert "Called" in page
    assert "ana" not in page


def test_two_approvals_through_the_api(app: Flask) -> None:
    rule(app, "web", 2, ["ana", "bob"])
    number = file_request(app, "sam", CSR)
    client, url = app.test_client(), f"/api/v1/registration/requests/{number}/approval"
    ana, bob = ({"headers": api_headers(app, name)} for name in ("ana", "bob"))
    first = client.post(url, json={"profile_version": 1}, **ana)
    assert first.status_code == 202
    answer = first.get_json()
    assert (answer["status"], answer["approvals_given"], answer["approvals_required"]) == (
        "pending",
        1,
        2,
    )
    assert [a["officer"] for a in answer["approvals"]] == ["ana"]
    assert client.post(url, json={"profile_version": 1}, **ana).status_code == 409
    assert client.post(url, json={"profile_version": 1}, **bob).get_json()["status"] == "approved"


def test_one_real_approval_never_stands_for_two(app: Flask) -> None:
    """Ana approves, Bob rejects; the request changed to want one approval only."""
    rule(app, "web", 2, ["ana", "bob"])
    number = file_request(app, "sam", CSR)
    approve(app, number, "ana")
    with app.app_context():
        session = get_session()
        request = session.get(CertificateRequest, number)
        bob, ana = accounts.find(session, "bob"), accounts.find(session, "ana")
        assert request is not None
        assert bob is not None
        assert ana is not None
        registration.reject(session, request, bob, actor="bob", reason="No")
        session.commit()
        ana_id = ana.id
    _sql(
        app,
        "UPDATE certificate_requests SET status = 'approved', approvals_required = 1, "
        "decided_by_id = :ana WHERE id = :id",
        ana=ana_id,
        id=number,
    )
    with app.app_context(), pytest.raises(jobs.IssuanceError, match="filed with"):
        jobs.issue_certificate(number)


def test_the_requester_never_counts_among_several(app: Flask) -> None:
    sign_in(app, app.test_client(), "both", ("ra", "subscriber"))
    attach_everywhere(app, "both")
    allow(app, "both", ["web", "other"])
    rule(app, "web", 2, ["ana", "bob"])
    number = file_request(app, "both", CSR)
    assert _refused(app, number, "both") == "self-approval"
    # Only eve and the requester could approve twice under "other".
    rule(app, "other", 2, ["eve"])
    with pytest.raises(ProfileError) as caught:
        file_request(app, "both", CSR, "other")
    assert [(p.field, p.code) for p in caught.value.problems] == [("profile", "no-officers")]


def test_all_approvals_are_for_the_same_version(app: Flask) -> None:
    rule(app, "web", 2, ["ana", "bob"])
    number = file_request(app, "sam", CSR)
    approve(app, number, "ana")
    with app.app_context():
        profile = profile_store.find(get_session(), "web")
        assert profile is not None
        content = {**profile.current.content, "title": "Changed"}
        profile_store.update(get_session(), profile, actor="tests", base=1, content=content)
        get_session().commit()
    assert _refused(app, number, "bob", version=2) == "stale"
    page = _client(app, "ana", "ra").get(f"/ra/requests/{number}").get_data(as_text=True)
    assert "The profile is now at version 2: the first approval settled" in page
    approve(app, number, "bob", version=1)
    run_signer(app)
    assert certificate_of(app, number)


def test_approvals_start_again_after_a_refusal_by_the_signer(app: Flask) -> None:
    rule(app, "web", 2, ["ana", "bob"])
    number = file_request(app, "sam", CSR)
    approve(app, number, "ana")
    approve(app, number, "bob")
    _sql(app, "UPDATE profiles SET active = false")
    run_signer(app)
    assert _status(app, number) == "failed"
    page = _client(app, "ana", "ra").get(f"/ra/requests/{number}?lang=fr").get_data(as_text=True)
    assert '(en anglais) : <span lang="en">the profile is disabled</span>' in page
    _sql(app, "UPDATE profiles SET active = true")
    approve(app, number, "ana")
    assert _status(app, number) == "pending"
    approve(app, number, "bob")
    run_signer(app)
    assert certificate_of(app, number)


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ("DELETE FROM request_approvals WHERE officer_id = :ana", "1 of 2 approvals"),
        ("UPDATE request_approvals SET officer_id = :eve WHERE officer_id = :ana", "could not"),
        ("UPDATE request_approvals SET officer_id = :sam WHERE officer_id = :ana", "their own"),
    ],
)
def test_the_signer_counts_again(app: Flask, change: str, why: str) -> None:
    rule(app, "web", 2, ["ana", "bob"])
    number = file_request(app, "sam", CSR)
    approve(app, number, "ana")
    approve(app, number, "bob")
    with app.app_context():
        ids = {}
        for name in ("ana", "eve", "sam"):
            user = accounts.find(get_session(), name)
            assert user is not None
            ids[name] = user.id
    _sql(app, change, **{k: v for k, v in ids.items() if f":{k}" in change})
    with app.app_context(), pytest.raises(jobs.IssuanceError, match=why):
        jobs.issue_certificate(number)
    assert _status(app, number) == "failed"


# The rule ------------------------------------------------------------------------------


def test_changes_spare_the_requests_in_progress(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    rule(app, "web", 2, ["bob", "eve"])
    # One approval is still enough, from those attached then.
    assert _refused(app, number, "eve") == "not-attached"
    page = _client(app, "eve", "ra").get(f"/ra/requests/{number}").get_data(as_text=True)
    assert "the officers who were must decide" in page
    assert f"/ra/requests/{number}/reject" not in page
    ana = _client(app, "ana", "ra")
    assert ana.get(f"/ra/requests/{number}").status_code == 200
    approve(app, number, "ana")
    run_signer(app)
    assert certificate_of(app, number)
    # Nothing is left for ana to do: the profile is no longer theirs.
    assert ana.get(f"/ra/requests/{number}").status_code == 404
    assert _refused(app, file_request(app, "sam", CSR), "ana") == "not-attached"


def test_never_more_approvals_than_officers(app: Flask) -> None:
    assert _rule_refused(app, 3, ["ana", "bob"]) == "not-enough"
    assert _rule_refused(app, 1, []) == "not-enough"
    assert _rule_refused(app, 0, ["ana"]) == "approvals"
    assert _rule_refused(app, 1, ["sam"]) == "unknown"
    attach_everywhere(app, "eve")
    rule(app, "web", 3, ["ana", "bob"])
    with app.app_context():
        eve = accounts.find(get_session(), "eve")
        assert eve is not None
        with pytest.raises(officers.OfficerError, match="web needs 3"):
            officers.set_everywhere(get_session(), eve, actor="tests", value=False)
        get_session().rollback()
    rule(app, "web", 2, ["ana", "bob"])
    _sql(app, "UPDATE users SET active = false WHERE username IN ('ana', 'eve')")
    with pytest.raises(ProfileError):
        file_request(app, "sam", CSR)
    assert _rule_refused(app, 2, ["ana", "bob"]) == "not-enough"


def test_self_approval_excludes_several_approvals(app: Flask) -> None:
    add_profile(app, "lax", self_approval=True)
    assert _rule_refused(app, 10**30, ["ana", "bob"]) == "not-enough"
    assert _rule_refused(app, 2, ["ana", "bob"], "lax") == "self-approval"
    assert _rule_refused(app, 2, ["ana", "bob"], self_approval=True) == "self-approval"
    # Unticked at the same time, several approvals are fine.
    rule(app, "lax", 2, ["ana", "bob"], self_approval=False)
    with app.app_context():
        lax = profile_store.find(get_session(), "lax")
        assert lax is not None
        assert (lax.approvals, lax.self_approval) == (2, False)


def test_the_profile_versions_no_longer_hold_self_approval(app: Flask) -> None:
    with app.app_context():
        profile = profile_store.find(get_session(), "web")
        assert profile is not None
        content = {**profile.current.content, "title": "Changed"}
        profile_store.update(get_session(), profile, actor="t", base=1, content=content)
        get_session().commit()
        assert "self_approval" not in profile.current.content
        assert profile.self_approval is False


def test_ca_administrators_set_the_rule(app: Flask) -> None:
    carole = _client(app, "carole", "ca")
    page = carole.get("/ca/profiles/web").get_data(as_text=True)
    assert 'id="officer-ana"' in page
    refused = carole.post(
        "/ca/profiles/web/approval", data={"approvals": "3", "officers": ["ana", "bob"]}
    )
    assert refused.status_code == 409
    html = refused.get_data(as_text=True)
    assert "more approvals than it has active officers" in html
    assert 'value="3"' in html
    before = len(_audit(app, "profile.approval"))
    data = {"approvals": "2", "officers": ["ana", "bob"]}
    assert carole.post("/ca/profiles/web/approval", data=data).status_code == 303
    assert carole.post("/ca/profiles/web/approval", data=data).status_code == 303
    changes = _audit(app, "profile.approval")
    assert len(changes) == before + 1
    assert changes[-1] == {
        "before": {"approvals": 1, "officers": ["ana", "bob"]},
        "after": {"approvals": 2, "officers": ["ana", "bob"]},
    }
    assert carole.post("/ca/officers/eve", data={"every_profile": "1"}).status_code == 303
    assert _audit(app, "officer.every-profile.allow")
    assert "Detach eve" in carole.get("/ca/officers/").get_data(as_text=True)
    assert carole.post("/ca/officers/eve", data={"every_profile": "0"}).status_code == 303
    assert _audit(app, "officer.every-profile.withdraw")
    assert carole.post("/ca/officers/sam", data={"every_profile": "1"}).status_code == 404
    ana = _client(app, "ana", "ra")
    assert ana.get("/ca/officers/").status_code == 403
    assert ana.post("/ca/profiles/web/approval", data=data).status_code == 403


def test_the_rule_through_the_api(app: Flask) -> None:
    client, carole = app.test_client(), {"headers": api_headers(app, "carole", ("ca",))}
    url = "/api/v1/profiles/web/approval"
    assert client.get(url, **carole).get_json() == {
        "approvals": 1,
        "officers": ["ana", "bob"],
        "every_profile": [],
        "self_approval": False,
    }
    own = {"approvals": 1, "officers": ["ana", "bob"], "self_approval": True}
    assert client.put(url, json=own, **carole).get_json()["self_approval"] is True
    # Left out, it stays: several approvals are refused while it is on.
    two = {"approvals": 2, "officers": ["ana", "bob"]}
    assert client.put(url, json=two, **carole).status_code == 409
    own["self_approval"] = False
    assert client.put(url, json=own, **carole).get_json()["self_approval"] is False
    body: dict[str, Any] = {"approvals": 3, "officers": ["ana", "bob"]}
    assert client.put(url, json=body, **carole).status_code == 409
    assert client.put(url, json={**body, "officers": ["sam"]}, **carole).status_code == 422
    assert client.put(url, json={**body, "approvals": 2}, **carole).get_json()["approvals"] == 2
    people = "/api/v1/officers"
    changed = client.patch(f"{people}/eve", json={"every_profile": True}, **carole).get_json()
    assert changed["profiles"] == ["other", "web"]
    assert [o["username"] for o in client.get(people, **carole).get_json()] == ["ana", "bob", "eve"]
    assert client.patch(f"{people}/sam", json={"every_profile": True}, **carole).status_code == 404
    eve = {"headers": api_headers(app, "eve")}
    assert client.put(url, json=body, **eve).status_code == 403


def test_requests_filed_before_the_rule_existed(app: Flask) -> None:
    """Migration 0006 keeps them decidable by any officer, with one approval."""
    pending = file_request(app, "sam", CSR)
    approved = file_request(app, "sam", CSR, comment="another")
    approve(app, approved, "ana")
    for statement in (
        "DROP TABLE request_approvals, request_officers, profile_officers, officers_everywhere",
        "ALTER TABLE certificate_requests DROP COLUMN approvals_required, DROP COLUMN round",
        "ALTER TABLE profiles DROP COLUMN approvals, DROP COLUMN self_registration,"
        " DROP COLUMN self_approval",
        "DROP TABLE proposals",
        "ALTER TABLE certificate_authorities DROP COLUMN revoked_through_id",
        "DROP TABLE certificate_challenges",
        "ALTER TABLE users DROP COLUMN email_verified, DROP COLUMN confirmed_email",
        "DROP TABLE crls, ocsp_responders, ocsp_responses, revocation_requests",
        "ALTER TABLE certificate_authorities DROP COLUMN revoked_at, DROP COLUMN revocation_reason",
        "DROP TABLE settings, email_confirmations, ca_profile_versions, ca_profiles",
        "DROP TRIGGER audit_entries_advance_head ON audit_entries",
        "DROP FUNCTION aineca_audit_advance_head(), aineca_audit_lock_head()",
        "DROP TABLE signin_failures",
        "ALTER TABLE users ADD COLUMN failed_logins integer NOT NULL DEFAULT 0,"
        " ADD COLUMN locked_until timestamptz",
        "DROP TABLE web_sessions",
        "ALTER TABLE api_tokens DROP COLUMN roles",
        "DROP TABLE earlier_ca_certificates",
        "DROP INDEX ix_certificate_authorities_public_key_sha256",
        "DROP INDEX " + ", ".join(LOOKUP_INDEXES),
        "DROP TABLE audit_verifications",
        "ALTER TABLE users DROP COLUMN setup_by_mail, DROP COLUMN setup_by_hand",
        "DROP TABLE request_messages",
        "ALTER TABLE certificate_requests DROP COLUMN closed_at",
        "DROP FUNCTION aineca_ca_guard() CASCADE",
        "DROP FUNCTION aineca_crl_guard() CASCADE",
        "DROP TABLE compromised_keys",
        "DROP TABLE account_openings",
        "DROP TABLE audit_personal_values",
        "DROP TABLE api_token_names",
        "CREATE TABLE IF NOT EXISTS alembic_version (version_num varchar(32) PRIMARY KEY)",
        "DELETE FROM alembic_version",
        "INSERT INTO alembic_version VALUES ('0005')",
    ):
        _sql(app, statement)
    result = app.test_cli_runner().invoke(args=["db", "upgrade"])
    assert result.exit_code == 0, result.output
    run_signer(app)
    assert certificate_of(app, approved)
    approve(app, pending, "eve")
    run_signer(app)
    assert certificate_of(app, pending)


def _subscriber_in_use(app: Flask, name: str) -> None:
    sign_in(app, app.test_client(), name, ("subscriber",))
    with app.app_context():
        user = accounts.find(get_session(), name)
        assert user is not None
        accounts.set_password(user, "a long enough password")
        get_session().commit()


def test_an_officer_reaches_no_subscriber_without_a_profile(app: Flask) -> None:
    """Only an officer attached to every profile, or an administrator, does."""
    _subscriber_in_use(app, "pat")
    eve = _client(app, "eve", "ra")
    assert eve.get("/ra/subscribers/pat").status_code == 404
    assert eve.post("/ra/subscribers/pat/reset", data={"confirm": "1"}).status_code == 404
    assert eve.post("/ra/subscribers/pat/profiles", data={"profiles": "other"}).status_code == 404
    api, headers = app.test_client(), api_headers(app, "eve")
    listed = api.get("/api/v1/subscribers", headers=headers).get_json()
    assert "pat" not in [user["username"] for user in listed]
    both = {"profiles": ["other"], "active": False}
    assert api.patch("/api/v1/subscribers/pat", json=both, headers=headers).status_code == 404
    with app.app_context():
        pat = accounts.find(get_session(), "pat")
        assert pat is not None
        assert pat.active
        assert subscribers.profiles_of(get_session(), pat) == []


def test_an_officer_gives_new_subscribers_one_of_their_profiles(app: Flask) -> None:
    eve = _client(app, "eve", "ra")
    page = eve.post("/ra/subscribers/new", data={"username": "newbie", "display_name": "N"})
    assert page.status_code == 400
    assert "Choose at least one of your profiles." in page.get_data(as_text=True)


def test_an_officer_and_a_ca_administrator_changing_profiles_at_once(
    app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    """They wait for each other, whatever order they reach the audit log in."""
    rule(app, "other", 1, ["ana", "eve"])
    both = threading.Barrier(2)
    record = audit.record
    seen: set[str] = set()

    def record_after_both(session: Any, **entry: Any) -> Any:
        name = threading.current_thread().name
        if name not in seen:
            seen.add(name)
            with contextlib.suppress(threading.BrokenBarrierError):
                both.wait(2)
            if name == "admin":
                time.sleep(0.3)
        return record(session, **entry)

    monkeypatch.setattr(audit, "record", record_after_both)
    errors: list[str] = []

    def officer() -> None:
        with app.app_context():
            session = get_session()
            try:
                ana = accounts.find(session, "ana")
                assert ana is not None
                signup.set_profiles(session, ana, actor="ana", names=["web", "other"])
                session.commit()
            except Exception as exc:  # noqa: BLE001 - what the test looks for
                session.rollback()
                errors.append(type(exc).__name__)

    def admin() -> None:
        with app.app_context():
            session = get_session()
            try:
                found = profile_store.find(session, "other")
                assert found is not None
                officers.set_approval(
                    session, found, actor="carl", approvals=1, names=["ana", "bob", "eve"]
                )
                session.commit()
            except Exception as exc:  # noqa: BLE001 - what the test looks for
                session.rollback()
                errors.append(type(exc).__name__)

    threads = [
        threading.Thread(target=officer, name="officer"),
        threading.Thread(target=admin, name="admin"),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert errors == []


def test_ca_administrators_allow_and_withdraw_self_approval(app: Flask) -> None:
    for value in (True, True, None, False):
        rule(app, "web", 1, ["ana", "bob"], self_approval=value)
    with app.app_context():
        session = get_session()
        found = profile_store.find(session, "web")
        assert found is not None
        assert found.self_approval is False
        entries = audit.list_entries(session, audit.EntryFilter(), 500)
        actions = [e.action for e in reversed(entries) if e.action.startswith("profile.self-")]
    assert actions == ["profile.self-approval.allow", "profile.self-approval.withdraw"]


def test_officers_read_self_approval_but_do_not_set_it(app: Flask) -> None:
    client, path = app.test_client(), "/api/v1/registration/self-approval-profiles"
    ana = api_headers(app, "ana", ("ra",))
    assert client.put(path, json={"profiles": ["web"]}, headers=ana).status_code == 405
    rule(app, "web", 1, ["ana", "bob"], self_approval=True)
    assert client.get(path, headers=ana).json == {"profiles": ["web"]}
    for roles in (("subscriber",), ("ca",)):
        stranger = api_headers(app, "x-" + roles[0], roles)
        assert client.get(path, headers=stranger).status_code == 403
