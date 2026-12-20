# SPDX-License-Identifier: GPL-3.0-or-later
"""Setup links sent to subscribers by e-mail (ADR 0044)."""

from __future__ import annotations

import datetime
import json
import re
from typing import Any

import pytest
from alembic import command
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import func, select, update

from aineca import audit, authorities, settings, signup
from aineca.audit import personal
from aineca.auth import accounts
from aineca.blueprints.signup import ADDRESS_LIMIT
from aineca.cli import alembic_config
from aineca.db import get_session
from aineca.jobs import mail as mail_jobs
from aineca.logsecrets import hide_secrets
from aineca.models.audit import AuditEntry
from aineca.models.auth import EmailConfirmation, User
from tests.conftest import api_headers, fingerprint_of, sign_in
from tests.pki import make_ca
from tests.registration import add_profile, attach_everywhere
from tests.smtp import Mailbox, mail_server, run_jobs, stop_workers, use


@pytest.fixture
def mailbox() -> Any:
    with mail_server() as found:
        yield found


@pytest.fixture
def app(db_app: Flask, mailbox: Mailbox) -> Flask:
    """Mail works, and the officer olga is attached to "web"; setup links go by hand."""
    db_app.config["WTF_CSRF_ENABLED"] = False
    use(db_app, mailbox)
    with db_app.app_context():
        root = make_ca("Root")
        for name, ca in (("root", root), ("issuing", make_ca("Issuing", root))):
            authorities.import_certificate(
                get_session(),
                actor="tests",
                name=name,
                data=ca.pem,
                expected_sha256=fingerprint_of(ca.pem),
            )
        get_session().commit()
    add_profile(db_app, "web", authorities={"classical": "issuing"})
    sign_in(db_app, db_app.test_client(), "olga", ("ra",))
    attach_everywhere(db_app, "olga")
    return db_app


def _client(app: Flask, username: str, *roles: str) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, username, roles)
    return client


def _allow(app: Flask, value: bool = True) -> None:
    with app.app_context():
        signup.allow_setup_by_mail(get_session(), actor="tests", value=value)
        get_session().commit()


def _invite(client: FlaskClient, username: str, email: str, **extra: str) -> Any:
    form = {"username": username, "email": email, "profiles": "web", "send_link": "1"}
    return client.post("/ra/subscribers/new", data={**form, **extra})


def _account(app: Flask, username: str) -> User | None:
    with app.app_context():
        found = accounts.find(get_session(), username)
        if found is not None:
            get_session().expunge(found)
        return found


def _all(app: Flask, action: str) -> list[AuditEntry]:
    with app.app_context():
        found = audit.list_entries(get_session(), audit.EntryFilter(), 500)
        for entry in found:
            get_session().expunge(entry)
        return [e for e in reversed(found) if e.action == action]


def _entries(app: Flask, action: str) -> list[tuple[str, str, dict[str, Any]]]:
    """The links made, as recorded before they are sent."""
    return [(e.actor, e.target, e.details) for e in _all(app, action) if e.outcome == "requested"]


# The officer's box ----------------------------------------------------------------------


def test_an_officer_sends_the_setup_link_by_mail(app: Flask, mailbox: Mailbox) -> None:
    _allow(app)
    olga = _client(app, "olga", "ra")
    assert 'name="send_link"' in olga.get("/ra/subscribers/new").get_data(as_text=True)
    page = _invite(olga, "sam", "Sam@Example.org")
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert "AINECA is sending the setup link to sam@example.org" in text
    assert "/setup/" not in text, "whoever creates the account never sees a working link"
    sam = _account(app, "sam")
    assert sam is not None
    assert sam.setup_hash is None
    assert sam.setup_by_mail

    run_jobs(app)
    to, subject, body = mailbox.last()
    assert (to, subject) == ("sam@example.org", "[AINECA] Set up your account")
    link = mailbox.link()
    assert link.startswith("/setup/")
    assert hide_secrets(f"GET {link} HTTP/1.1") == "GET /setup/[hidden] HTTP/1.1"
    assert "for 24 hours" in body
    sam = _account(app, "sam")
    assert sam is not None
    assert sam.setup_expires is not None
    left = sam.setup_expires - datetime.datetime.now(datetime.UTC)
    assert datetime.timedelta(hours=23) < left <= datetime.timedelta(hours=24)
    assert app.test_client().get(link).status_code == 200

    ((actor, target, details),) = _entries(app, signup.SETUP_ACTION)
    assert (actor, target) == ("olga", "user:sam")
    assert set(details["email"]) == {personal.REF, personal.MAC}
    assert "sam@example.org" not in json.dumps(details)


def test_the_box_is_off_by_default(app: Flask) -> None:
    with app.app_context():
        assert settings.get(get_session(), settings.SETUP_BY_MAIL) is False
    olga = _client(app, "olga", "ra")
    assert 'name="send_link"' not in olga.get("/ra/subscribers/new").get_data(as_text=True)
    refused = _invite(olga, "sam", "sam@example.org")
    assert refused.status_code == 409
    assert _account(app, "sam") is None, "nothing is created"


def test_it_needs_outgoing_mail(app: Flask) -> None:
    _allow(app)
    app.config["SMTP_HOST"] = ""
    olga = _client(app, "olga", "ra")
    assert _invite(olga, "sam", "sam@example.org").status_code == 409
    with app.app_context(), pytest.raises(signup.SignupError):
        signup.allow_setup_by_mail(get_session(), actor="tests", value=True)


def test_the_link_needs_an_address(app: Flask) -> None:
    _allow(app)
    refused = _invite(_client(app, "olga", "ra"), "sam", "")
    assert refused.status_code == 400
    assert "Type the e-mail address the setup link goes to." in refused.get_data(as_text=True)
    assert _account(app, "sam") is None


def test_only_a_subscriber_gets_the_link_by_mail(app: Flask, mailbox: Mailbox) -> None:
    _allow(app)
    root = _client(app, "root", "admin")
    form = {"username": "rae", "email": "rae@example.org", "send_link": "1"}
    for roles in (["ra"], ["subscriber", "auditor"]):
        refused = root.post("/admin/users/new", data={**form, "roles": roles})
        assert refused.status_code == 400
        assert "Only a subscriber&#39;s setup link goes by e-mail." in refused.get_data(
            as_text=True
        )
        assert _account(app, "rae") is None
    done = root.post("/admin/users/new", data={**form, "roles": ["subscriber"]})
    assert done.status_code == 200
    assert "/setup/" not in done.get_data(as_text=True)
    run_jobs(app)
    assert mailbox.last()[0] == "rae@example.org"
    assert _entries(app, signup.SETUP_ACTION)[0][:2] == ("root", "user:rae")


def test_without_the_box_the_link_is_handed_over(app: Flask, mailbox: Mailbox) -> None:
    _allow(app)
    page = _invite(_client(app, "olga", "ra"), "sam", "sam@example.org", send_link="")
    assert "/setup/" in page.get_data(as_text=True)
    run_jobs(app)
    assert mailbox.messages == []


def test_a_stopped_worker_creates_nothing(app: Flask) -> None:
    _allow(app)
    stop_workers(app)
    assert _invite(_client(app, "olga", "ra"), "sam", "sam@example.org").status_code == 503
    assert _account(app, "sam") is None


# The page that sends a new link ---------------------------------------------------------


def _ask(app: Flask, address: str) -> str:
    client = app.test_client()
    response = client.post("/setup-link/", data={"email": address})
    assert (response.status_code, response.location) == (303, "/setup-link/sent")
    # Each page has its own nonce: only that differs.
    return re.sub(r'nonce="[^"]+"', "", client.get("/setup-link/sent").get_data(as_text=True))


def _accounts(app: Flask) -> None:
    """One account of each kind, each with its own address."""
    olga = _client(app, "olga", "ra")
    assert _invite(olga, "waiting", "waiting@example.org").status_code == 200
    _invite(olga, "byhand", "byhand@example.org", send_link="")
    assert _invite(olga, "inuse", "inuse@example.org").status_code == 200
    with app.app_context():
        session = get_session()
        accounts.create(
            session, actor="t", username="officer", roles=["ra"], email="officer@example.org"
        )
        inuse = accounts.find(session, "inuse")
        assert inuse is not None
        accounts.succeeded(inuse)
        # Reset after use: a mailbox alone never opens it again.
        accounts.reset(session, inuse, actor="olga")
        session.commit()


def test_the_page_answers_the_same_for_every_address(app: Flask, mailbox: Mailbox) -> None:
    _allow(app)
    _accounts(app)
    run_jobs(app)
    mailbox.messages.clear()
    pages = {
        address: _ask(app, address)
        for address in (
            "waiting@example.org",
            "byhand@example.org",
            "inuse@example.org",
            "officer@example.org",
            "nobody@example.org",
        )
    }
    assert len(set(pages.values())) == 1, "the page never tells who has an account"
    run_jobs(app)
    assert [m["To"] for m in mailbox.messages] == ["waiting@example.org"]
    assert mailbox.link().startswith("/setup/")


def test_a_new_link_replaces_the_one_before(app: Flask, mailbox: Mailbox) -> None:
    _allow(app)
    _invite(_client(app, "olga", "ra"), "sam", "sam@example.org")
    run_jobs(app)
    first = mailbox.link()
    _ask(app, "SAM@example.org")
    run_jobs(app)
    second = mailbox.link()
    client = app.test_client()
    assert client.get(first).status_code == 404
    assert client.get(second).status_code == 200
    actors = [actor for actor, _t, _d in _entries(app, signup.SETUP_ACTION)]
    assert actors[0] == "olga"
    assert actors[1].startswith("anonymous@")


def test_limits_per_address_and_account(app: Flask, mailbox: Mailbox) -> None:
    _allow(app)
    _invite(_client(app, "olga", "ra"), "sam", "sam@example.org")
    for _n in range(signup.ADDRESS_LIMIT + 1):
        _ask(app, "sam@example.org")
    run_jobs(app)
    assert len(mailbox.messages) == signup.ADDRESS_LIMIT, "per address and hour"

    # An hour later, the address may get messages again, but not this account today.
    with app.app_context():
        earlier = datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=2)
        get_session().execute(update(EmailConfirmation).values(created=earlier))
        get_session().commit()
    _ask(app, "sam@example.org")
    run_jobs(app)
    assert len(mailbox.messages) == signup.ACCOUNT_LIMIT, "per account and day"
    refused = [e for e in _all(app, signup.SETUP_ACTION) if e.outcome == "refused"]
    assert [e.details["reason"] for e in refused] == ["three setup links in a day"]


def test_an_address_changed_meanwhile_gets_nothing(app: Flask, mailbox: Mailbox) -> None:
    _allow(app)
    _invite(_client(app, "olga", "ra"), "sam", "sam@example.org")
    with app.app_context():
        get_session().execute(update(User).values(email="other@example.org"))
        get_session().commit()
    run_jobs(app)
    assert mailbox.messages == []
    assert _entries(app, signup.SETUP_ACTION) == []
    assert [e.outcome for e in _all(app, signup.SETUP_ACTION)] == ["refused"]


def test_the_page_is_hidden_while_links_go_by_hand(app: Flask) -> None:
    client = app.test_client()
    assert client.get("/setup-link/").status_code == 404
    assert client.post("/setup-link/", data={"email": "a@example.org"}).status_code == 404
    assert "/setup-link/" not in client.get("/login").get_data(as_text=True)
    _allow(app)
    assert client.get("/setup-link/").status_code == 200
    assert 'href="/setup-link/"' in client.get("/login").get_data(as_text=True)
    signed_in = _client(app, "sam", "subscriber")
    assert signed_in.get("/setup-link/").location == "/"


def test_turning_it_off_stops_the_links_waiting(app: Flask, mailbox: Mailbox) -> None:
    _allow(app)
    _invite(_client(app, "olga", "ra"), "sam", "sam@example.org")
    _allow(app, False)
    run_jobs(app)
    assert mailbox.messages == []


# Settings and API -----------------------------------------------------------------------


def test_only_administrators_turn_it_on(app: Flask) -> None:
    olga = _client(app, "olga", "ra")
    assert (
        olga.post("/admin/settings/setup-by-mail", data={"setup_by_mail": "1"}).status_code == 403
    )
    root = _client(app, "root", "admin")
    assert (
        root.post("/admin/settings/setup-by-mail", data={"setup_by_mail": "1"}).status_code == 303
    )
    with app.app_context():
        assert settings.get(get_session(), settings.SETUP_BY_MAIL) is True
    (entry,) = _all(app, "settings.change")
    assert (entry.actor, entry.target) == ("root", "setting:setup_by_mail")


def test_api(app: Flask, mailbox: Mailbox) -> None:
    client = app.test_client()
    admin, olga = api_headers(app, "root", ("admin",)), api_headers(app, "olga", ("ra",))
    new = {"username": "sam", "email": "sam@example.org", "profiles": ["web"], "send_link": True}
    assert client.post("/api/v1/subscribers", json=new, headers=olga).status_code == 409
    assert client.get("/api/v1/settings", headers=admin).json["setup_by_mail"] is False
    changed = client.patch("/api/v1/settings", json={"setup_by_mail": True}, headers=admin)
    assert changed.json["setup_by_mail"] is True

    made = client.post("/api/v1/subscribers", json=new, headers=olga)
    assert made.status_code == 201
    assert (made.json["setup_link"], made.json["link_sent"]) == (None, True)
    by_hand = client.post(
        "/api/v1/subscribers",
        json={**new, "username": "ann", "email": "ann@example.org", "send_link": False},
        headers=olga,
    )
    assert by_hand.json["link_sent"] is False
    assert "/setup/" in by_hand.json["setup_link"]

    other = {"username": "rae", "email": "rae@example.org", "roles": ["ra"], "send_link": True}
    assert client.post("/api/v1/users", json=other, headers=admin).status_code == 400
    run_jobs(app)
    assert [m["To"] for m in mailbox.messages] == ["sam@example.org"]
    with app.app_context():
        rows = get_session().scalars(select(EmailConfirmation)).all()
        assert [(r.purpose, r.actor) for r in rows] == [("setup", "olga (API token tests)")]


def test_turning_it_off_stops_a_link_asked_from_the_page(app: Flask, mailbox: Mailbox) -> None:
    """Even for an account its owner registered by themselves."""
    _allow(app)
    with app.app_context():
        session = get_session()
        sam, _secret = accounts.create(
            session, actor="t", username="sam", roles=["subscriber"], email="sam@example.org"
        )
        accounts.confirm_email(session, sam, actor="sam", email="sam@example.org")
        sam.setup_by_hand = False  # as signup.register leaves it
        session.commit()
    _ask(app, "sam@example.org")
    _allow(app, False)
    run_jobs(app)
    assert mailbox.messages == []


@pytest.mark.parametrize(
    "change",
    [{"email": "right@example.org"}, {"roles": ["subscriber", "admin"]}],
)
def test_a_change_withdraws_the_link_sent(
    app: Flask, mailbox: Mailbox, change: dict[str, Any]
) -> None:
    """A mistyped address, or rights given before the owner set the account up."""
    _allow(app)
    _invite(_client(app, "olga", "ra"), "sam", "wrong@example.org")
    run_jobs(app)
    link = mailbox.link()
    with app.app_context():
        session = get_session()
        sam = accounts.find(session, "sam")
        assert sam is not None
        accounts.update(session, sam, actor="root", acting_user=None, **change)
        session.commit()
    assert app.test_client().get(link).status_code == 404
    sam = _account(app, "sam")
    assert sam is not None
    assert sam.setup_by_mail is ("email" in change)


def test_a_failed_send_is_recorded_and_made_again(app: Flask, mailbox: Mailbox) -> None:
    _allow(app)
    mailbox.recipient_answer = "550 no"
    _invite(_client(app, "olga", "ra"), "sam", "sam@example.org")
    run_jobs(app)
    assert mailbox.messages == []
    outcomes = [e.outcome for e in _all(app, signup.SETUP_ACTION)]
    assert outcomes == ["requested", "failed"], "recorded before the link is sent"
    with app.app_context():
        (number,) = get_session().scalars(select(EmailConfirmation.id))
    mailbox.recipient_answer = "250 ok"
    with app.app_context():
        mail_jobs.deliver(number)
    assert app.test_client().get(mailbox.link()).status_code == 200
    outcomes = [e.outcome for e in _all(app, signup.SETUP_ACTION)]
    assert outcomes == ["requested", "failed", "requested"]


def test_an_unqueued_message_shows_no_link(app: Flask, monkeypatch: pytest.MonkeyPatch) -> None:
    _allow(app)

    def refuse(*_args: Any, **_kwargs: Any) -> None:
        raise signup.SignupError("queue", "the job queue is out of reach")

    monkeypatch.setattr(signup, "_queue", refuse)
    page = _invite(_client(app, "olga", "ra"), "sam", "sam@example.org")
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert "/setup/" not in text
    assert "nobody can set the account up yet" in text
    sam = _account(app, "sam")
    assert sam is not None
    assert sam.setup_hash is None
    assert [e.outcome for e in _all(app, signup.SETUP_ACTION)] == ["failed"]


def test_the_page_counts_requests_per_network_address(app: Flask) -> None:
    _allow(app)
    client = app.test_client()
    for _n in range(ADDRESS_LIMIT):
        assert client.post("/setup-link/", data={"email": "nobody"}).status_code == 400
    assert client.post("/setup-link/", data={"email": "x@example.org"}).status_code == 429


def test_a_retry_after_turning_it_off_sends_nothing(app: Flask, mailbox: Mailbox) -> None:
    """A link asked from the page, refused once by the server, then the switch cleared."""
    _allow(app)
    with app.app_context():
        session = get_session()
        sam, _secret = accounts.create(
            session, actor="t", username="sam", roles=["subscriber"], email="sam@example.org"
        )
        accounts.confirm_email(session, sam, actor="sam", email="sam@example.org")
        sam.setup_by_hand = False  # as signup.register leaves it
        session.commit()
    mailbox.recipient_answer = "451 come back later"
    _ask(app, "sam@example.org")
    run_jobs(app)
    _allow(app, False)
    mailbox.recipient_answer = "250 ok"
    with app.app_context():
        (number,) = get_session().scalars(select(EmailConfirmation.id))
        mail_jobs.deliver(number)
    assert mailbox.messages == []


def test_a_registration_asked_again_does_not_need_the_switch(app: Flask, mailbox: Mailbox) -> None:
    """Its link is retried even with setup links by e-mail off."""
    with app.app_context():
        session = get_session()
        sam, _secret = accounts.create(
            session, actor="t", username="sam", roles=["subscriber"], email="sam@example.org"
        )
        accounts.confirm_email(session, sam, actor="sam", email="sam@example.org")
        sam.setup_by_hand = False  # as signup.register leaves it
        session.add(EmailConfirmation(email="sam@example.org", previous="", language="en"))
        session.commit()
        (number,) = session.scalars(select(EmailConfirmation.id))
    mailbox.recipient_answer = "451 come back later"
    with app.app_context(), pytest.raises(mail_jobs.MessageNotSentError):
        mail_jobs.deliver(number)
    mailbox.recipient_answer = "250 ok"
    with app.app_context():
        mail_jobs.deliver(number)
        row = get_session().get(EmailConfirmation, number)
        assert row is not None
        assert row.purpose == signup.RESUME
    assert app.test_client().get(mailbox.link()).status_code == 200


def test_a_link_handed_over_after_a_reset_stays(app: Flask, mailbox: Mailbox) -> None:
    _allow(app)
    _invite(_client(app, "olga", "ra"), "sam", "wrong@example.org")
    run_jobs(app)
    with app.app_context():
        session = get_session()
        sam = accounts.find(session, "sam")
        assert sam is not None
        secret = accounts.reset(session, sam, actor="olga")
        accounts.update(session, sam, actor="olga", acting_user=None, email="right@example.org")
        session.commit()
        assert sam.setup_by_mail is False
    assert app.test_client().get(f"/setup/{secret}").status_code == 200
    _ask(app, "right@example.org")
    run_jobs(app)
    assert len(mailbox.messages) == 1, "after a reset, links go by hand only"


def test_a_withdrawn_link_is_recorded(app: Flask, mailbox: Mailbox) -> None:
    _allow(app)
    _invite(_client(app, "olga", "ra"), "sam", "wrong@example.org")
    run_jobs(app)
    with app.app_context():
        session = get_session()
        sam = accounts.find(session, "sam")
        assert sam is not None
        accounts.update(session, sam, actor="olga", acting_user=None, email="right@example.org")
        session.commit()
    (entry,) = _all(app, "user.update")
    assert entry.details["setup_link"] == "withdrawn"


def test_a_change_withdraws_a_link_a_registrant_asked_for(app: Flask, mailbox: Mailbox) -> None:
    _allow(app)
    with app.app_context():
        session = get_session()
        sam, _secret = accounts.create(
            session, actor="t", username="sam", roles=["subscriber"], email="sam@example.org"
        )
        accounts.confirm_email(session, sam, actor="sam", email="sam@example.org")
        sam.setup_by_hand = False  # as signup.register leaves it
        sam.setup_hash = None
        session.commit()
    _ask(app, "sam@example.org")
    run_jobs(app)
    link = mailbox.link()
    with app.app_context():
        session = get_session()
        sam = accounts.find(session, "sam")
        assert sam is not None
        changes = accounts.update(
            session, sam, actor="olga", acting_user=None, roles=["subscriber", "ra"]
        )
        session.commit()
        assert changes["setup_link"] == "withdrawn"
    assert app.test_client().get(link).status_code != 200


def test_nobody_replaces_a_link_handed_over(app: Flask, mailbox: Mailbox) -> None:
    _allow(app)
    with app.app_context():
        session = get_session()
        sam, _secret = accounts.create(
            session, actor="t", username="sam", roles=["subscriber"], email="sam@example.org"
        )
        accounts.confirm_email(session, sam, actor="sam", email="sam@example.org")
        secret = accounts.reset(session, sam, actor="olga")
        session.commit()
    _ask(app, "sam@example.org")
    run_jobs(app)
    assert mailbox.messages == []
    assert app.test_client().get(f"/setup/{secret}").status_code == 200
    assert [e.details.get("reason") for e in _all(app, signup.SETUP_ACTION)] == [
        "a link handed over still works"
    ]
    # Once it no longer works, the owner may ask again.
    with app.app_context():
        get_session().execute(
            update(User).where(User.username == "sam").values(setup_expires=func.now())
        )
        get_session().commit()
    _ask(app, "sam@example.org")
    run_jobs(app)
    assert len(mailbox.messages) == 1


def test_links_waiting_at_the_upgrade_count_as_handed_over(app: Flask) -> None:
    with app.app_context():
        session = get_session()
        _made, _secret = accounts.create(
            session, actor="t", username="ana", roles=["ra"], email="ana@example.org"
        )
        session.commit()
        session.close()
        command.downgrade(alembic_config(), "0026")
        command.upgrade(alembic_config(), "head")
        session = get_session()
        ana = accounts.find(session, "ana")
        assert ana is not None
        assert ana.setup_by_hand
        accounts.update(session, ana, actor="t", acting_user=None, roles=["ra", "auditor"])
        session.commit()
        assert ana.setup_hash is not None, "a link handed over stays"
