# SPDX-License-Identifier: GPL-3.0-or-later
"""Outgoing e-mail, self-registration, and verified e-mail addresses."""

from __future__ import annotations

import datetime
import json
import ssl
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from flask import Flask
from flask.testing import FlaskClient
from rq import Queue
from sqlalchemy import select, update

from aineca import audit, mail, settings, signup
from aineca.audit import personal
from aineca.auth import accounts
from aineca.config import ConfigError, load_settings
from aineca.db import get_session
from aineca.jobs import DEFAULT_QUEUE, SERIALIZER, get_redis
from aineca.jobs import mail as mail_jobs
from aineca.models.auth import EmailConfirmation, User
from aineca.models.pki import Profile
from aineca.subscribers import profiles_of
from tests.conftest import api_headers, fingerprint_of, make_app, sign_in
from tests.pki import make_ca
from tests.registration import add_profile, attach_everywhere
from tests.smtp import Mailbox, mail_server, run_jobs, start_worker, stop_workers, use

SMTP = {
    "SECRET_KEY": "a-test-secret-of-at-least-32-bytes",
    "SMTP_HOST": "smtp.example.org",
    "MAIL_FROM": "pki@example.org",
    "PUBLIC_URL": "https://pki.example.org",
}


# Configuration and addresses ---------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"SMTP_SECURITY": "plain"}, "SMTP_SECURITY must be"),
        ({"SMTP_SECURITY": "none"}, "relay on this machine"),
        ({"SMTP_PORT": 0}, "port number"),
        ({"SMTP_USERNAME": "aineca"}, "go together"),
        ({"MAIL_FROM": ""}, "MAIL_FROM"),
        ({"MAIL_FROM": "a@example.org\nBcc: b@example.org"}, "MAIL_FROM"),
        (
            {
                "SMTP_HOST": "localhost",
                "SMTP_SECURITY": "none",
                "SMTP_USERNAME": "a",
                "SMTP_PASSWORD": "b",
            },
            "starttls or tls",
        ),
    ],
)
def test_bad_mail_settings_are_refused(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        load_settings({**SMTP, **changes}, {})


def test_the_smtp_password_is_a_secret() -> None:
    from aineca.config import describe

    found = load_settings({**SMTP, "SMTP_USERNAME": "a", "SMTP_PASSWORD": "hidden"}, {})
    assert describe(found)["SMTP_PASSWORD"] == "***"


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        (" Alice@Example.ORG ", "alice@example.org"),
        ("a.b+c@example.org", "a.b+c@example.org"),
        ("zoe@café.fr", "zoe@xn--caf-dma.fr"),
        ("alice", None),
        ("alice@localhost", None),
        ("a b@example.org", None),
        ("alice@example.org\nBcc: bob@example.org", None),
        ("alice@example.org, bob@example.org", None),
        ("<alice@example.org>", None),
        (".alice@example.org", None),
        ("alice@-example.org", None),
        ("alice@example..org", None),
        (f"{'a' * 65}@example.org", None),
        ("", None),
    ],
)
def test_addresses(typed: str, expected: str | None) -> None:
    assert mail.normalise(typed) == expected


def test_a_server_without_a_trusted_certificate_gets_nothing(tmp_path: Path) -> None:
    fake = make_ca("localhost", ca=False)
    (tmp_path / "cert.pem").write_bytes(fake.pem)
    (tmp_path / "key.pem").write_bytes(
        fake.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "cert.pem", tmp_path / "key.pem")
    app = make_app(**{k: v for k, v in SMTP.items() if k != "SECRET_KEY"})
    with mail_server(context) as mailbox, app.app_context():
        app.config.update(SMTP_HOST="localhost", SMTP_PORT=mailbox.port, SMTP_SECURITY="tls")
        with pytest.raises(ssl.SSLCertVerificationError):
            mail.send(mail.from_file(), "alice@example.org", "Subject", "Text")
        assert mailbox.messages == []


def test_a_worker_without_mail_settings_says_so() -> None:
    app = make_app()
    with app.app_context(), pytest.raises(mail.MailNotConfiguredError):
        mail.send(mail.from_file(), "alice@example.org", "Subject", "Text")


def test_starttls_is_not_optional() -> None:
    """A server that does not offer STARTTLS is never given the message in clear."""
    app = make_app(**{k: v for k, v in SMTP.items() if k != "SECRET_KEY"})
    with mail_server() as mailbox, app.app_context():
        app.config.update(SMTP_HOST="localhost", SMTP_PORT=mailbox.port)
        with pytest.raises(OSError, match="STARTTLS"):
            mail.send(mail.from_file(), "alice@example.org", "Subject", "Text")
        assert mailbox.messages == []


# With the services -------------------------------------------------------------------


@pytest.fixture
def mailbox() -> Iterator[Mailbox]:
    with mail_server() as found:
        yield found


@pytest.fixture
def app(db_app: Flask, mailbox: Mailbox) -> Flask:
    """Mail works, and "web" belongs to the officer olga; nothing is open yet."""
    db_app.config["WTF_CSRF_ENABLED"] = False
    use(db_app, mailbox)
    with db_app.app_context():
        session = get_session()
        from aineca import authorities

        root = make_ca("Root")
        for name, ca in (("root", root), ("issuing", make_ca("Issuing", root))):
            authorities.import_certificate(
                session,
                actor="tests",
                name=name,
                data=ca.pem,
                expected_sha256=fingerprint_of(ca.pem),
            )
        session.commit()
    for name in ("web", "mail"):
        add_profile(db_app, name, authorities={"classical": "issuing"})
    sign_in(db_app, db_app.test_client(), "olga", ("ra",))
    attach_everywhere(db_app, "olga")
    return db_app


def _client(app: Flask, username: str, *roles: str) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, username, roles)
    return client


def _open(app: Flask) -> None:
    with app.app_context():
        session = get_session()
        olga = accounts.find(session, "olga")
        assert olga is not None
        signup.allow(session, actor="tests", value=True)
        signup.set_profiles(session, olga, actor="olga", names=["web"])
        session.commit()


def _audit(app: Flask, prefix: str) -> list[tuple[str, str, dict[str, Any]]]:
    with app.app_context():
        entries = audit.list_entries(get_session(), audit.EntryFilter(), 500)
        found = [e for e in reversed(entries) if e.action.startswith(prefix)]
        return [(e.action, e.target, e.details) for e in found]


SAM = {"username": "sam", "profile": "web"}


def _ask(app: Flask, address: str) -> FlaskClient:
    client = app.test_client()
    response = client.post("/register/", data={"email": address})
    assert (response.status_code, response.location) == (303, "/register/sent")
    assert "Read your messages" in client.get("/register/sent").get_data(as_text=True)
    return client


def test_register_from_the_portal_to_the_second_factor(app: Flask, mailbox: Mailbox) -> None:
    _open(app)
    client = app.test_client()
    assert 'href="/register/"' in client.get("/").get_data(as_text=True)
    assert "Profile web" in client.get("/register/").get_data(as_text=True)
    client.get("/register/?lang=fr")
    client.post("/register/", data={"email": "Sam@Example.org"})
    with app.app_context():
        queue = Queue(DEFAULT_QUEUE, connection=get_redis(), serializer=SERIALIZER)
        job = queue.jobs[0]
        assert all(isinstance(arg, int) for arg in job.args), "only a number is queued"
        assert get_session().scalars(select(EmailConfirmation)).one().secret_hash is None
    run_jobs(app)
    to, subject, text = mailbox.last()
    assert (to, subject) == ("sam@example.org", "[AINECA] Créez votre compte")
    assert "https://pki.example.org/register/" in text
    assert mailbox.messages[-1]["Auto-Submitted"] == "auto-generated"

    link = mailbox.link()
    page = client.get(f"{link}?lang=en").get_data(as_text=True)
    # The only profile open is chosen already.
    assert 'value="web" aria-describedby="profile-hint" required checked' in page
    assert "sam@example.org" in page
    for bad, message in (("olga", "is taken"), ("Sam!", "lower-case")):
        refused = client.post(link, data={"username": bad, "profile": "web"})
        assert refused.status_code == 400
        assert message in refused.get_data(as_text=True)
    done = client.post(
        link, data={"username": "sam", "display_name": "Sam Martin", "profile": "web"}
    )
    assert done.status_code == 303
    assert done.location.startswith("/setup/")
    assert "Sam Martin" in client.get(done.location).get_data(as_text=True)
    with app.app_context():
        session = get_session()
        sam = accounts.find(session, "sam")
        assert sam is not None
        assert (sam.email, sam.role_names) == ("sam@example.org", {"subscriber"})
        assert sam.email_verified is not None
        assert [p.name for p in profiles_of(session, sam)] == ["web"]
    used = client.get(link)
    assert used.status_code == 404, "the link works once"
    assert "This link to create your account has expired, or was already used." in used.get_data(
        as_text=True
    )
    actions = [a for a, target, _d in _audit(app, "") if target == "user:sam"]
    assert actions == ["user.create", "user.email.confirm", "subscriber.profiles"]


def test_a_registrant_chooses_one_open_profile(app: Flask, mailbox: Mailbox) -> None:
    _open(app)
    with app.app_context():
        session = get_session()
        olga = accounts.find(session, "olga")
        assert olga is not None
        signup.set_profiles(session, olga, actor="olga", names=["web", "mail"])
        session.commit()
    client = _ask(app, "sam@example.org")
    run_jobs(app)
    link = mailbox.link()
    page = client.get(link).get_data(as_text=True)
    assert 'id="profile-web"' in page
    assert 'id="profile-mail"' in page
    assert "checked" not in page.split('id="profile-mail"')[1].split(">")[0]
    with app.app_context():
        session = get_session()
        hidden = session.scalar(select(Profile).where(Profile.name == "mail"))
        assert hidden is not None
        hidden.active = False  # open, but disabled meanwhile
        session.commit()
    for chosen in ({}, {"profile": "other"}, {"profile": ["web", "mail"]}, {"profile": "mail"}):
        refused = client.post(link, data={"username": "sam", **chosen})
        assert refused.status_code == 400
        assert "Choose one of the profiles offered." in refused.get_data(as_text=True)
    with app.app_context():
        session = get_session()
        assert accounts.find(session, "sam") is None
        hidden = session.scalar(select(Profile).where(Profile.name == "mail"))
        assert hidden is not None
        hidden.active = True
        session.commit()
    # A refusal keeps what was chosen.
    kept = client.post(link, data={"username": "Bad Name", "profile": "mail"})
    assert 'value="mail" aria-describedby="profile-hint" required checked' in kept.get_data(
        as_text=True
    )
    assert client.post(link, data={"username": "sam", "profile": "mail"}).status_code == 303
    with app.app_context():
        session = get_session()
        sam = accounts.find(session, "sam")
        assert sam is not None
        assert [p.name for p in profiles_of(session, sam)] == ["mail"]


def test_a_profile_closed_meanwhile_is_refused(app: Flask, mailbox: Mailbox) -> None:
    _open(app)
    client = _ask(app, "sam@example.org")
    run_jobs(app)
    with app.app_context():
        session = get_session()
        olga = accounts.find(session, "olga")
        assert olga is not None
        signup.set_profiles(session, olga, actor="olga", names=["mail"])
        session.commit()
    refused = client.post(mailbox.link(), data=SAM)
    assert refused.status_code == 400
    assert "Choose one of the profiles offered." in refused.get_data(as_text=True)


def test_registration_is_closed_until_everyone_agrees(app: Flask) -> None:
    anyone = app.test_client()

    def closed() -> bool:
        portal = anyone.get("/").get_data(as_text=True)
        missing = anyone.get("/register/").status_code == 404
        assert missing == ("/register/" not in portal)
        return missing

    assert closed()
    admin, olga = _client(app, "root", "admin"), _client(app, "olga", "ra")
    assert admin.post("/admin/settings/self-registration", data={"allowed": "1"}).status_code == 303
    assert "No profile is open" in admin.get("/admin/settings").get_data(as_text=True)
    assert closed()
    page = olga.get("/ra/subscribers/").get_data(as_text=True)
    assert 'id="open-web"' in page
    saved = olga.post("/ra/subscribers/-/open-profiles", data={"profiles": ["web"]})
    assert saved.status_code == 303
    assert not closed()
    app.config["SMTP_HOST"] = ""
    assert closed()
    app.config["SMTP_HOST"] = "127.0.0.1"
    assert admin.post("/admin/settings/self-registration").status_code == 303
    assert closed()
    assert _audit(app, "settings.") == [
        ("settings.change", "setting:self_registration", {"before": False, "after": True}),
        ("settings.change", "setting:self_registration", {"before": True, "after": False}),
    ]
    assert [(a, t) for a, t, _d in _audit(app, "profile.self")] == [
        ("profile.self-registration.allow", "profile:web")
    ]


def test_allowing_needs_mail(app: Flask) -> None:
    app.config["SMTP_HOST"] = ""
    admin = _client(app, "root", "admin")
    assert "cannot send e-mail yet" in admin.get("/admin/settings").get_data(as_text=True)
    refused = admin.post("/admin/settings/self-registration", data={"allowed": "1"})
    assert refused.status_code == 409
    assert admin.post("/admin/settings/test-mail").status_code == 503


def test_officers_open_their_own_profiles_only(app: Flask) -> None:
    other = _client(app, "otto", "ra")
    refused = other.post("/ra/subscribers/-/open-profiles", data={"profiles": ["web"]})
    assert refused.status_code == 400
    _open(app)
    assert other.post("/ra/subscribers/-/open-profiles").status_code == 303
    with app.app_context():
        assert [p.name for p in signup.open_profiles(get_session())] == ["web"]


@pytest.mark.parametrize("role", ["ca", "ra", "auditor", "subscriber"])
def test_only_administrators_change_the_settings(app: Flask, role: str) -> None:
    client = _client(app, f"only-{role}", role)
    assert client.get("/admin/settings").status_code == 403
    assert client.post("/admin/settings/self-registration").status_code == 403
    assert client.post("/admin/settings/test-mail").status_code == 403
    headers = api_headers(app, f"only-{role}", (role,))
    assert client.get("/api/v1/settings", headers=headers).status_code == 403


def test_the_page_does_not_tell_who_has_an_account(app: Flask, mailbox: Mailbox) -> None:
    _open(app)
    with app.app_context():
        accounts.create(
            get_session(), actor="t", username="alice", roles=["subscriber"], email="A@example.org"
        )
        get_session().commit()
    _ask(app, "a@example.org")
    run_jobs(app)
    _to, subject, text = mailbox.last()
    assert subject == "[AINECA] You already have an account"
    assert "alice" not in text, "the address was never confirmed: it may be a stranger's"
    assert "/register/" not in text
    assert "/setup/" not in text


def test_an_unfinished_registration_can_go_on(app: Flask, mailbox: Mailbox) -> None:
    _open(app)
    client = _ask(app, "sam@example.org")
    run_jobs(app)
    first = client.post(mailbox.link(), data={"username": "sam", "profile": "web"}).location
    _ask(app, "sam@example.org")
    run_jobs(app)
    assert mailbox.last()[1] == "[AINECA] Finish creating your account"
    assert client.get(first).status_code == 404
    assert client.get(mailbox.link()).status_code == 200
    # Once in use, a mailbox alone never opens the account, even after a reset.
    with app.app_context():
        session = get_session()
        sam = accounts.find(session, "sam")
        assert sam is not None
        accounts.succeeded(sam)
        accounts.reset(session, sam, actor="olga")
        session.commit()
    _ask(app, "sam@example.org")
    run_jobs(app)
    assert mailbox.last()[1] == "[AINECA] You already have an account"


def test_limits(app: Flask, mailbox: Mailbox) -> None:
    _open(app)
    for _n in range(signup.ADDRESS_LIMIT + 2):
        _ask(app, "victim@example.org")
    run_jobs(app)
    assert len(mailbox.messages) == signup.ADDRESS_LIMIT
    client = app.test_client()
    for _n in range(5):
        last = client.post("/register/", data={"email": "nobody"})
        assert last.status_code == 400
    assert client.post("/register/", data={"email": "new@example.org"}).status_code == 429


def test_links_expire(app: Flask, mailbox: Mailbox) -> None:
    _open(app)
    client = _ask(app, "sam@example.org")
    run_jobs(app)
    link = mailbox.link()
    assert client.get(link).status_code == 200
    with app.app_context():
        past = datetime.datetime.now(datetime.UTC) - datetime.timedelta(minutes=1)
        get_session().execute(update(EmailConfirmation).values(expires=past))
        get_session().commit()
    assert client.get(link).status_code == 404
    assert client.post(link, data={"username": "sam", "profile": "web"}).status_code == 404


def test_two_links_make_one_account(app: Flask, mailbox: Mailbox) -> None:
    _open(app)
    client = _ask(app, "sam@example.org")
    _ask(app, "sam@example.org")
    run_jobs(app)
    second = mailbox.link()
    mailbox.messages.pop()
    assert client.post(mailbox.link(), data=SAM).status_code == 303
    refused = client.post(second, data={"username": "sam2", "profile": "web"})
    assert refused.status_code == 400
    assert "An account has this address by now" in refused.get_data(as_text=True)


def test_a_used_link_is_not_sent_again(app: Flask, mailbox: Mailbox) -> None:
    """A message queued twice, or late, is not sent once the link served."""
    _open(app)
    client = _ask(app, "sam@example.org")
    run_jobs(app)
    assert client.post(mailbox.link(), data=SAM).status_code == 303
    with app.app_context():
        (number,) = get_session().scalars(select(EmailConfirmation.id))
    sent = len(mailbox.messages)
    with app.app_context():
        mail_jobs.deliver(number)
    assert len(mailbox.messages) == sent


def test_a_refused_message_is_retried_and_reported(app: Flask, mailbox: Mailbox) -> None:
    _open(app)
    admin = _client(app, "root", "admin")
    mailbox.recipient_answer = "451 come back later"
    _ask(app, "sam@example.org")
    run_jobs(app)
    with app.app_context():
        queue = Queue(DEFAULT_QUEUE, connection=get_redis(), serializer=SERIALIZER)
        assert len(queue.scheduled_job_registry) == 1
        status = settings.get(get_session(), settings.MAIL_STATUS)
        assert (status["code"], status["detail"]) == ("recipient", "451")
    page = admin.get("/admin/settings").get_data(as_text=True)
    assert "The server refuses the recipient&#39;s address. 451" in page
    assert "sam@example.org" not in page


# Changing one's address --------------------------------------------------------------


def test_change_of_address(app: Flask, mailbox: Mailbox) -> None:
    client = _client(app, "sam", "subscriber")
    with app.app_context():
        get_session().execute(
            update(User).where(User.username == "sam").values(email="old@example.org")
        )
        get_session().commit()
    assert "not confirmed" in client.get("/account/").get_data(as_text=True)
    assert client.post("/account/email", data={"email": "nope"}).status_code == 400
    assert client.post("/account/email", data={"email": "new@example.org"}).status_code == 303
    run_jobs(app)
    to, _subject, text = mailbox.last()
    assert to == "new@example.org"
    assert "sam" in text
    link = mailbox.link()
    assert link.startswith("/account/email/")

    def address() -> tuple[str, bool]:
        with app.app_context():
            user = accounts.find(get_session(), "sam")
            assert user is not None
            return user.email, user.email_verified is not None

    assert client.get(link).status_code == 200
    assert address() == ("old@example.org", False), "opening the link changes nothing"
    assert _client(app, "eve", "subscriber").post(link).status_code == 404
    anonymous = app.test_client().get(link)
    assert anonymous.status_code == 302
    assert client.post(link).status_code == 303
    assert address() == ("new@example.org", True)
    used = client.post(link)
    assert used.status_code == 404
    assert "Your account keeps its present address." in used.get_data(as_text=True)
    run_jobs(app)
    to, _subject, text = mailbox.last()
    assert to == "old@example.org"
    assert "new@example.org" not in text
    ((action, target, details),) = _audit(app, "user.email")
    assert (action, target) == ("user.email.confirm", "user:sam")
    assert details["email_verified"] == {"before": False, "after": True}
    # The addresses can be erased: the chain holds only references to them.
    assert "example.org" not in json.dumps(details)
    with app.app_context():
        shown = personal.reveal(get_session(), action, details)
    assert {(item.ref, item.state, item.value) for item in shown} == {
        (details["email"]["before"]["personal"], "present", "old@example.org"),
        (details["email"]["after"]["personal"], "present", "new@example.org"),
    }
    again = client.post("/account/email", data={"email": "new@example.org"})
    assert again.status_code == 400
    assert "confirmed already" in again.get_data(as_text=True)


def test_a_change_needs_a_recent_sign_in(app: Flask) -> None:
    client = _client(app, "sam", "subscriber")
    with client.session_transaction() as cookie:
        cookie["auth"] -= 3600
    assert client.post("/account/email", data={"email": "new@example.org"}).status_code == 403


def test_an_address_typed_by_an_officer_is_not_confirmed(app: Flask) -> None:
    _client(app, "sam", "subscriber")
    with app.app_context():
        session = get_session()
        sam = accounts.find(session, "sam")
        assert sam is not None
        accounts.confirm_email(session, sam, actor="sam", email="sam@example.org")
        session.commit()
    olga = _client(app, "olga", "ra")
    form = {"display_name": "Sam", "email": "sam@example.org", "active": "1"}
    olga.post("/ra/subscribers/sam", data=form)
    headers = api_headers(app, "olga", ("ra",))
    assert olga.get("/api/v1/subscribers/sam", headers=headers).json["email_verified"] is True
    olga.post("/ra/subscribers/sam", data={**form, "email": "other@example.org"})
    assert olga.get("/api/v1/subscribers/sam", headers=headers).json["email_verified"] is False


# Settings ----------------------------------------------------------------------------


def test_a_stopped_worker_is_not_silent(app: Flask) -> None:
    """Nothing is promised, and nothing counts in the limit."""
    _open(app)
    sam, anyone = _client(app, "sam", "subscriber"), app.test_client()
    stop_workers(app)
    for _try in range(signup.ADDRESS_LIMIT + 1):
        refused = sam.post("/account/email", data={"email": "sam@example.org"})
        assert refused.status_code == 503
        assert "job worker is not running" in refused.get_data(as_text=True)
    refused = anyone.post("/register/", data={"email": "sam@example.org"})
    assert refused.status_code == 503
    assert "worker" not in refused.get_data(as_text=True)
    start_worker(app)
    assert sam.post("/account/email", data={"email": "sam@example.org"}).status_code == 303


def test_failed_messages_do_not_count(app: Flask, mailbox: Mailbox) -> None:
    sam = _client(app, "sam", "subscriber")

    def ask() -> int:
        return sam.post("/account/email", data={"email": "sam@example.org"}).status_code

    mailbox.recipient_answer = "550 no"
    for _try in range(signup.ADDRESS_LIMIT + 1):
        assert ask() == 303
        run_jobs(app)
    mailbox.recipient_answer = "250 ok"
    for _try in range(signup.ADDRESS_LIMIT):
        assert ask() == 303
        run_jobs(app)
    assert len(mailbox.messages) == signup.ADDRESS_LIMIT
    assert ask() == 400


def test_api(app: Flask) -> None:
    client = app.test_client()
    admin, olga = api_headers(app, "root", ("admin",)), api_headers(app, "olga", ("ra",))
    path = "/api/v1/settings"
    assert client.get(path, headers=admin).json == {
        "self_registration": False,
        "setup_by_mail": False,
        "self_approval": False,
        "mail": {
            "host": "127.0.0.1",
            "port": app.config["SMTP_PORT"],
            "security": "none",
            "username": "",
            "sender": "AINECA <pki@example.org>",
        },
        "mail_from_file": True,
        "mail_ready": True,
        "worker_running": True,
        "self_registration_open": False,
    }
    changed = client.patch(path, json={"self_registration": True}, headers=admin)
    assert changed.json["self_registration"] is True
    mine = "/api/v1/registration/open-profiles"
    assert client.get(mine, headers=olga).json == {"profiles": []}
    assert client.put(mine, json={"profiles": ["nope"]}, headers=olga).status_code == 422
    assert client.put(mine, json={"profiles": ["web"]}, headers=olga).json == {"profiles": ["web"]}
    assert client.get(path, headers=admin).json["self_registration_open"] is True
    app.config["SMTP_HOST"] = ""
    assert client.patch(path, json={"self_registration": True}, headers=admin).status_code == 409


def test_signed_in_people_do_not_register(app: Flask) -> None:
    _open(app)
    client = _client(app, "sam", "subscriber")
    assert client.get("/register/").location == "/"


@pytest.mark.parametrize("who", ["officer", "administrator"])
def test_a_reset_is_told_at_the_last_confirmed_address(
    app: Flask, mailbox: Mailbox, who: str
) -> None:
    """Even after someone else typed another address."""
    sign_in(app, app.test_client(), "pat", ("subscriber",))
    with app.app_context():
        session = get_session()
        pat = accounts.find(session, "pat")
        assert pat is not None
        accounts.confirm_email(session, pat, actor="pat", email="pat@example.org")
        session.commit()
    olga = _client(app, "olga", "ra")
    form = {"display_name": "Pat", "email": "typed@example.org", "active": "1"}
    assert olga.post("/ra/subscribers/pat", data=form).status_code == 303
    before = len(mailbox.messages)
    if who == "officer":
        assert olga.post("/ra/subscribers/pat/reset", data={"confirm": "1"}).status_code == 200
    else:
        ada = _client(app, "ada", "admin")
        assert ada.post("/admin/users/pat/reset", data={"confirm": "1"}).status_code == 200
    run_jobs(app)
    assert len(mailbox.messages) == before + 1
    to, subject, text = mailbox.last()
    assert (to, subject.endswith("Your account was reset")) == ("pat@example.org", True)
    assert "pat" in text


def test_a_reset_is_not_told_to_an_address_never_confirmed(app: Flask, mailbox: Mailbox) -> None:
    sign_in(app, app.test_client(), "pat", ("subscriber",))
    with app.app_context():
        session = get_session()
        pat = accounts.find(session, "pat")
        assert pat is not None
        pat.email = "typed@example.org"
        session.commit()
    before = len(mailbox.messages)
    assert (
        _client(app, "olga", "ra")
        .post("/ra/subscribers/pat/reset", data={"confirm": "1"})
        .status_code
        == 200
    )
    run_jobs(app)
    assert len(mailbox.messages) == before


def test_opening_a_profile_twice_at_once_is_recorded_once(app: Flask) -> None:
    started = threading.Event()

    def second() -> None:
        with app.app_context():
            session = get_session()
            olga = accounts.find(session, "olga")
            assert olga is not None
            started.set()
            signup.set_profiles(session, olga, actor="olga", names=["web"])
            session.commit()

    with app.app_context():
        session = get_session()
        olga = accounts.find(session, "olga")
        assert olga is not None
        signup.set_profiles(session, olga, actor="olga", names=["web"])
        session.flush()
        other = threading.Thread(target=second)
        other.start()
        started.wait(10)
        time.sleep(0.5)  # the other one reads the profile meanwhile
        session.commit()
    other.join(10)
    assert len(_audit(app, "profile.self-registration.allow")) == 1
