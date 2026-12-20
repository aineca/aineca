# SPDX-License-Identifier: GPL-3.0-or-later
"""Messages on a request: who reads and writes them, what they hold, how long they stay."""

from __future__ import annotations

import datetime
import hashlib
import hmac
from collections.abc import Iterator
from typing import Any

import pytest
from flask import Flask
from flask.testing import FlaskClient
from rq import Queue
from rq.registry import ScheduledJobRegistry
from sqlalchemy import func, select, text

from aineca import audit, discussion
from aineca.auth import tokens
from aineca.db import get_engine, get_session
from aineca.jobs import DEFAULT_FUNCTIONS, DEFAULT_QUEUE, SERIALIZER, get_redis, retention
from aineca.jobs import mail as mail_jobs
from aineca.models.ra import RequestMessage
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
    rule,
    run_signer,
    signer_store,
)
from tests.smtp import Mailbox, mail_server, run_jobs, use

pytestmark = pytest.mark.services
CSR = make_csr("www.example.org", ["www.example.org"])


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SignerStore]:
    with signer_store(tmp_path_factory.mktemp("signer") / "store") as made:
        yield made


@pytest.fixture
def mailbox() -> Iterator[Mailbox]:
    with mail_server() as found:
        yield found


@pytest.fixture
def app(db_app: Flask, keys: SignerStore, mailbox: Mailbox) -> Iterator[Flask]:
    """sam asks under "web", which rita decides on; otto decides on "other" only."""
    db_app.config["WTF_CSRF_ENABLED"] = False
    use(db_app, mailbox)
    install(db_app, keys)
    add_profile(db_app)
    add_profile(db_app, "other")
    for name, roles in (
        ("sam", ("subscriber",)),
        ("eve", ("subscriber",)),
        ("rita", ("ra",)),
        ("otto", ("ra",)),
        ("adam", ("admin",)),
        ("cara", ("ca",)),
        ("audrey", ("auditor",)),
    ):
        sign_in(db_app, db_app.test_client(), name, roles)
    attach_everywhere(db_app, "rita")
    rule(db_app, "other", 1, ["otto"])
    allow(db_app, "sam", ["web"])
    allow(db_app, "eve", ["web", "other"])
    with db_app.app_context():
        get_redis().delete(*get_redis().keys("aineca:message-notice:*") or ["none"])
    yield db_app
    service.detach()


def _client(app: Flask, username: str) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, username, ())
    return client


def _sql(app: Flask, statement: str, **values: Any) -> None:
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text(statement), values)


def _count(app: Flask) -> int:
    with app.app_context():
        return get_session().scalar(select(func.count()).select_from(RequestMessage)) or 0


def _write(app: Flask, username: str, number: int, body: str) -> int:
    with app.app_context():
        return (
            _client(app, username)
            .post(
                f"/{'my' if username in {'sam', 'eve'} else 'ra'}/requests/{number}/messages",
                data={"message": body},
            )
            .status_code
        )


# Reading and writing -------------------------------------------------------------------


def test_the_author_and_the_officer_talk(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    sam, rita = _client(app, "sam"), _client(app, "rita")
    sent = sam.post(f"/my/requests/{number}/messages", data={"message": "Which key size?"})
    assert sent.status_code == 303
    assert sent.headers["Location"].endswith(f"/my/requests/{number}#messages")
    page = rita.get(f"/ra/requests/{number}").get_data(as_text=True)
    assert "Which key size?" in page
    answer = "P-384, please.\n<script>alert(1)</script> **bold** [x](https://e.test)"
    assert rita.post(f"/ra/requests/{number}/messages", data={"message": answer}).status_code == 303
    mine = sam.get(f"/my/requests/{number}").get_data(as_text=True)
    assert "&lt;script&gt;alert(1)&lt;/script&gt; **bold** [x](https://e.test)" in mine
    assert "<script>alert(1)" not in mine
    assert "<strong>" not in mine
    assert 'href="https://e.test"' not in mine
    assert "rita" not in mine, "the author does not see the officers' names"
    assert "Registration authority" in mine


def test_the_api_reads_and_writes(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    mine = api_headers(app, "sam", ("subscriber",))
    officer = api_headers(app, "rita", ("ra",))
    admin = api_headers(app, "adam", ("admin",))
    client = app.test_client()
    made = client.post(
        f"/api/v1/my/requests/{number}/messages", json={"body": "Hello"}, headers=mine
    )
    assert made.status_code == 201
    assert made.json["by_author"] is True
    assert "author" not in made.json
    answer = client.post(
        f"/api/v1/registration/requests/{number}/messages", json={"body": "Hi"}, headers=officer
    )
    assert answer.status_code == 201
    assert answer.json["author"] == "rita"
    assert (
        client.post(
            f"/api/v1/admin/requests/{number}/messages", json={"body": "Admin"}, headers=admin
        ).status_code
        == 201
    )
    listed = client.get(f"/api/v1/my/requests/{number}/messages", headers=mine).json
    assert [(m["body"], m["by_author"]) for m in listed] == [
        ("Hello", True),
        ("Hi", False),
        ("Admin", False),
    ]
    assert all("author" not in m for m in listed)
    seen = client.get(f"/api/v1/admin/requests/{number}/messages", headers=admin).json
    assert [m["author"] for m in seen] == ["sam", "rita", "adam"]


def test_the_administrators_read_and_write_on_their_page(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    _write(app, "sam", number, "Anyone there?")
    adam = _client(app, "adam")
    found = adam.get(f"/admin/requests/?number={number}")
    assert found.status_code == 303
    page = adam.get(found.headers["Location"]).get_data(as_text=True)
    assert "Anyone there?" in page
    assert adam.post(f"/admin/requests/{number}", data={"message": "Yes."}).status_code == 303
    assert adam.get("/admin/requests/?number=12x").status_code == 400
    assert adam.get("/admin/requests/?number=99999999999").status_code == 400


# Who may not ---------------------------------------------------------------------------

# Every place that reads or writes messages, with {n} for the request's number.
PAGES = (
    ("get", "/my/requests/{n}"),
    ("post", "/my/requests/{n}/messages"),
    ("get", "/ra/requests/{n}"),
    ("post", "/ra/requests/{n}/messages"),
    ("get", "/admin/requests/{n}"),
    ("post", "/admin/requests/{n}"),
)
API = (
    ("get", "/api/v1/my/requests/{n}/messages"),
    ("post", "/api/v1/my/requests/{n}/messages"),
    ("get", "/api/v1/registration/requests/{n}/messages"),
    ("post", "/api/v1/registration/requests/{n}/messages"),
    ("get", "/api/v1/admin/requests/{n}/messages"),
    ("post", "/api/v1/admin/requests/{n}/messages"),
)
# The pages each of those who may read reach; the rest must refuse.
OPEN_TO = {
    "sam": {"/my/requests/{n}", "/my/requests/{n}/messages", "/api/v1/my/requests/{n}/messages"},
    "rita": {
        "/ra/requests/{n}",
        "/ra/requests/{n}/messages",
        "/api/v1/registration/requests/{n}/messages",
    },
    "adam": {"/admin/requests/{n}", "/api/v1/admin/requests/{n}/messages"},
}
SECRET = "only for sam and the authority"


@pytest.mark.parametrize("who", ["eve", "otto", "cara", "audrey", "anonymous"])
def test_nobody_else_reads_or_writes(app: Flask, who: str) -> None:
    """Another subscriber, an officer of another profile, a CA admin, an auditor, nobody."""
    number = file_request(app, "sam", CSR)
    _write(app, "sam", number, SECRET)
    theirs = file_request(app, "eve", CSR, profile="other")
    before = _count(app)
    page = app.test_client() if who == "anonymous" else _client(app, who)
    roles = {"eve": ("subscriber",), "otto": ("ra",), "cara": ("ca",), "audrey": ("auditor",)}
    headers = {} if who == "anonymous" else api_headers(app, who, roles[who])
    # The request itself, the next numbers and far ones: guessed, or none at all.
    guesses = [n for n in (number, number + 1, number + 7, 2**31 - 1) if n != theirs]
    for n in guesses:
        for method, path in PAGES:
            answer = getattr(page, method)(path.format(n=n), data={"message": "Let me in"})
            assert answer.status_code in {302, 401, 403, 404}, (method, path, n)
            assert SECRET not in answer.get_data(as_text=True)
        for method, path in API:
            answer = getattr(app.test_client(), method)(
                path.format(n=n), json={"body": "Let me in"}, headers=headers
            )
            assert answer.status_code in {401, 403, 404}, (method, path, n)
            assert SECRET not in answer.get_data(as_text=True)
    assert _count(app) == before


@pytest.mark.parametrize("who", ["sam", "rita", "adam"])
def test_those_who_may_reach_only_their_own_places(app: Flask, who: str) -> None:
    number = file_request(app, "sam", CSR)
    _write(app, "sam", number, SECRET)
    roles = {"sam": ("subscriber",), "rita": ("ra",), "adam": ("admin",)}
    headers = api_headers(app, who, roles[who])
    page = _client(app, who)
    for method, path in PAGES + API:
        if path in OPEN_TO[who]:
            continue
        if path.startswith("/api/"):
            answer = getattr(app.test_client(), method)(
                path.format(n=number), json={"body": "x"}, headers=headers
            )
        else:
            answer = getattr(page, method)(path.format(n=number), data={"message": "x"})
        assert answer.status_code in {403, 404}, (who, method, path)
        assert SECRET not in answer.get_data(as_text=True)


def test_a_former_subscriber_reads_but_no_longer_writes(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    _write(app, "rita", number, "Here it is.")
    approve(app, number, "rita")
    run_signer(app)
    _sql(
        app, "DELETE FROM user_roles WHERE user_id = (SELECT id FROM users WHERE username = 'sam')"
    )
    sam = _client(app, "sam")
    assert "Here it is." in sam.get(f"/my/requests/{number}").get_data(as_text=True)
    with app.app_context():
        found = discussion.find(get_session(), number, _user(app, "sam"))
        assert found is not None
        assert not discussion.may_write(get_session(), _user(app, "sam"), found)


def _user(app: Flask, name: str) -> Any:
    from aineca.auth import accounts

    found = accounts.find(get_session(), name)
    assert found is not None
    return found


def test_a_disabled_officer_neither_reads_nor_writes(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    _sql(app, "UPDATE users SET active = false WHERE username = 'rita'")
    with app.app_context():
        request = get_session().get(discussion.CertificateRequest, number)
        assert request is not None
        assert not discussion.may_read(get_session(), _user(app, "rita"), request)
        with pytest.raises(discussion.DiscussionError):
            discussion.write(get_session(), request, _user(app, "rita"), actor="rita", body="x")


# What a message may hold ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "status"),
    [
        ("", 422),
        ("   \n ", 422),
        ("a" * (discussion.MAX_LENGTH + 1), 422),
        # Refused before any view reads it, as any control character.
        ("bell\x07", 400),
        ("nul\x00", 400),
        ("escape \x1b[31m", 400),
    ],
)
def test_a_message_is_checked(app: Flask, body: str, status: int) -> None:
    number = file_request(app, "sam", CSR)
    assert _write(app, "sam", number, body) == 400
    assert _count(app) == 0
    answer = app.test_client().post(
        f"/api/v1/my/requests/{number}/messages",
        json={"body": body},
        headers=api_headers(app, "sam", ("subscriber",)),
    )
    assert answer.status_code == status
    assert _count(app) == 0


def test_the_longest_message_passes(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert _write(app, "sam", number, "é" * discussion.MAX_LENGTH) == 303


def test_no_message_on_a_closed_request(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert _client(app, "sam").post(f"/my/requests/{number}/cancel").status_code == 303
    assert _write(app, "sam", number, "Too late") == 409
    assert _write(app, "rita", number, "Too late") == 409
    assert _count(app) == 0


def test_messages_per_request_are_limited(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    for _ in range(discussion.PER_REQUEST):
        assert _write(app, "sam", number, "again") == 303
    assert _write(app, "sam", number, "again") == 429
    assert _write(app, "rita", number, "my turn") == 303, "the limit is the account's"


def test_messages_per_day_are_limited(app: Flask, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(discussion, "PER_DAY", 3)
    first = file_request(app, "sam", CSR)
    second = file_request(app, "sam", make_csr("b.example.org", ["b.example.org"]))
    for number in (first, first, second):
        assert _write(app, "sam", number, "again") == 303
    assert _write(app, "sam", second, "again") == 429


# Who is told, and what -----------------------------------------------------------------


def test_the_notice_holds_a_link_and_never_the_text(app: Flask, mailbox: Mailbox) -> None:
    for name in ("sam", "rita"):
        _sql(
            app,
            "UPDATE users SET email = :email, email_verified = now() WHERE username = :name",
            email=f"{name}@example.org",
            name=name,
        )
    number = file_request(app, "sam", CSR)
    _write(app, "sam", number, "My secret question")
    run_jobs(app)
    assert len(mailbox.messages) == 1
    to, subject, body = mailbox.last()
    assert to == "rita@example.org"
    assert subject.endswith(f"New message on request {number}")
    assert "My secret question" not in body
    assert mailbox.link() == f"/ra/requests/{number}"
    _write(app, "sam", number, "And another")
    run_jobs(app)
    assert len(mailbox.messages) == 2, "each message is told"
    _write(app, "rita", number, "The answer")
    run_jobs(app)
    to, _subject, body = mailbox.last()
    assert to == "sam@example.org"
    assert "The answer" not in body
    assert mailbox.link() == f"/my/requests/{number}"


def test_the_notice_job_is_allowed() -> None:
    assert DEFAULT_FUNCTIONS[discussion.NOTICE_JOB] == (int, str)
    assert DEFAULT_FUNCTIONS[retention.PURGE_JOB] == ()
    assert mail_jobs.message_notice.__module__ + ".message_notice" == discussion.NOTICE_JOB


# The audit chain -----------------------------------------------------------------------


def test_the_audit_holds_a_digest_not_the_text(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    _write(app, "sam", number, "A text nobody else reads")
    with app.app_context():
        session = get_session()
        (entry,) = [
            e
            for e in audit.list_entries(session, audit.EntryFilter(), 100)
            if e.action == discussion.ACTION
        ]
        (message,) = session.scalars(select(RequestMessage))
        assert entry.actor == "sam"
        assert entry.target == f"request:{number}"
        assert "A text nobody else reads" not in str(entry.details)
        expected = hmac.new(message.mac_key, message.body.encode(), hashlib.sha256).hexdigest()
        assert entry.details == {"message": message.id, "hmac_sha256": expected}


# How long they stay --------------------------------------------------------------------


def _age(app: Flask, number: int, days: int) -> None:
    _sql(
        app,
        "UPDATE certificate_requests SET closed_at = now() - make_interval(days => :days) "
        "WHERE id = :n",
        days=days,
        n=number,
    )


def test_messages_go_30_days_after_a_rejection(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    kept = file_request(app, "sam", make_csr("k.example.org", ["k.example.org"]))
    _write(app, "sam", number, "Why?")
    _write(app, "sam", kept, "Still open")
    _client(app, "rita").post(f"/ra/requests/{number}/reject", data={"reason": "No."})
    with app.app_context():
        request = get_session().get(discussion.CertificateRequest, number)
        assert request is not None
        assert request.closed_at is not None
    _age(app, number, discussion.KEPT_DAYS - 1)
    with app.app_context():
        assert discussion.purge(get_session()) == 0
        get_session().commit()
    _age(app, number, discussion.KEPT_DAYS + 1)
    assert "Why?" not in _client(app, "sam").get(f"/my/requests/{number}").get_data(as_text=True)
    with app.app_context():
        assert discussion.purge(get_session()) == 1
        get_session().commit()
    assert _count(app) == 1


def test_messages_go_30_days_after_a_withdrawal(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    _write(app, "sam", number, "Never mind")
    _client(app, "sam").post(f"/my/requests/{number}/cancel")
    _age(app, number, discussion.KEPT_DAYS + 1)
    with app.app_context():
        assert discussion.purge(get_session()) == 1
        get_session().commit()


def test_messages_go_30_days_after_the_certificate(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    _write(app, "sam", number, "Thanks")
    approve(app, number, "rita")
    run_signer(app)
    with app.app_context():
        assert discussion.purge(get_session()) == 0
    # Issued certificates are never changed, but for this test.
    _sql(app, "ALTER TABLE certificates DISABLE TRIGGER USER")
    _sql(
        app,
        "UPDATE certificates SET created = now() - make_interval(days => :days) "
        "WHERE request_id = :n",
        days=discussion.KEPT_DAYS + 1,
        n=number,
    )
    _sql(app, "ALTER TABLE certificates ENABLE TRIGGER USER")
    with app.app_context():
        assert discussion.purge(get_session()) == 1
        get_session().commit()
    assert _count(app) == 0


def test_the_worker_job_purges_and_comes_again(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    _write(app, "sam", number, "Bye")
    _client(app, "sam").post(f"/my/requests/{number}/cancel")
    _age(app, number, discussion.KEPT_DAYS + 1)
    with app.app_context():
        get_redis().delete(retention.PLANNED)
        retention.start()
    run_jobs(app)
    assert _count(app) == 0
    with app.app_context():
        queue = Queue(DEFAULT_QUEUE, connection=get_redis(), serializer=SERIALIZER)
        planned = ScheduledJobRegistry(queue=queue).get_job_ids()
        assert len(planned) == 1
        when = ScheduledJobRegistry(queue=queue).get_scheduled_time(planned[0])
        left = when - datetime.datetime.now(datetime.UTC)
        assert datetime.timedelta(minutes=55) < left <= retention.EVERY
        # A worker starting meanwhile plans nothing more.
        retention.start()
        assert len(queue) == 0
        assert ScheduledJobRegistry(queue=queue).get_job_ids() == planned


def test_a_failed_purge_plans_the_next_one(app: Flask, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(_session: Any) -> int:
        raise RuntimeError("the database went away")

    monkeypatch.setattr(discussion, "purge", broken)
    with app.app_context():
        get_redis().delete(retention.PLANNED)
        retention.start()
    run_jobs(app)
    with app.app_context():
        queue = Queue(DEFAULT_QUEUE, connection=get_redis(), serializer=SERIALIZER)
        planned = ScheduledJobRegistry(queue=queue).get_job_ids()
        assert len(planned) == 1
        assert get_redis().get(retention.PLANNED) == planned[0].encode()


def test_a_run_left_from_before_plans_nothing(app: Flask) -> None:
    """After a long stop, the run planned before and the one a new worker plans meet once."""
    with app.app_context():
        queue = Queue(DEFAULT_QUEUE, connection=get_redis(), serializer=SERIALIZER)
        old = queue.enqueue(retention.PURGE_JOB)
        get_redis().delete(retention.PLANNED)
        retention.start()
        assert get_redis().get(retention.PLANNED) != old.id.encode()
    run_jobs(app)
    with app.app_context():
        assert len(ScheduledJobRegistry(queue=queue).get_job_ids()) == 1, "one chain"


def test_a_retried_notice_tells_only_those_it_missed(app: Flask, mailbox: Mailbox) -> None:
    for name in ("rita", "otto"):
        _sql(
            app,
            "UPDATE users SET email = :email, email_verified = now() WHERE username = :name",
            email=f"{name}@example.org",
            name=name,
        )
    attach_everywhere(app, "otto")
    number = file_request(app, "sam", CSR)
    mailbox.recipient_answer = "250 ok"
    with app.app_context():
        session = get_session()
        request = session.get(discussion.CertificateRequest, number)
        assert request is not None
        message = discussion.write(session, request, _user(app, "sam"), actor="sam", body="Hi")
        session.commit()
        refused = {"otto@example.org"}
        original = mail_jobs._send

        def flaky(session: Any, address: str, *rest: Any) -> Exception | None:
            if address in refused:
                return OSError("try later")
            return original(session, address, *rest)

        mail_jobs._send = flaky  # type: ignore[assignment]
        try:
            with pytest.raises(mail_jobs.MessageNotSentError):
                mail_jobs.message_notice(message.id, "en")
            refused.clear()
            mail_jobs.message_notice(message.id, "en")
        finally:
            mail_jobs._send = original  # type: ignore[assignment]
    assert sorted(m["To"] for m in mailbox.messages) == ["otto@example.org", "rita@example.org"]


def test_an_author_who_cannot_open_the_page_is_not_told(app: Flask, mailbox: Mailbox) -> None:
    _sql(
        app,
        "UPDATE users SET email = 'sam@example.org', email_verified = now() WHERE username = 'sam'",
    )
    number = file_request(app, "sam", CSR)
    _sql(
        app,
        "DELETE FROM user_roles WHERE user_id = (SELECT id FROM users WHERE username = :n)",
        n="sam",
    )
    _write(app, "rita", number, "Still there?")
    run_jobs(app)
    assert mailbox.messages == []


def test_a_refused_message_is_given_back(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    answer = _client(app, "sam").post(
        f"/my/requests/{number}/messages", data={"message": "x" * (discussion.MAX_LENGTH + 1)}
    )
    assert answer.status_code == 400
    page = answer.get_data(as_text=True)
    assert "x" * (discussion.MAX_LENGTH + 1) in page
    assert 'aria-invalid="true" aria-describedby="message-error message-hint"' in page
    assert 'id="message-error"' in page


def test_the_forms_need_their_token(app: Flask) -> None:
    app.config["WTF_CSRF_ENABLED"] = True
    number = file_request(app, "sam", CSR)
    for name, path in (
        ("sam", f"/my/requests/{number}/messages"),
        ("rita", f"/ra/requests/{number}/messages"),
        ("adam", f"/admin/requests/{number}"),
    ):
        assert _client(app, name).post(path, data={"message": "x"}).status_code == 400
    assert _count(app) == 0


def test_an_officer_detached_reads_while_the_request_is_open(app: Flask) -> None:
    rule(app, "other", 1, ["otto"])
    number = file_request(app, "eve", CSR, profile="other")
    rule(app, "other", 1, ["rita"])
    otto = _client(app, "otto")
    assert otto.get(f"/ra/requests/{number}").status_code == 200
    assert _write(app, "otto", number, "Still mine") == 303
    _client(app, "eve").post(f"/my/requests/{number}/cancel")
    assert otto.get(f"/ra/requests/{number}").status_code == 404


def test_a_token_acts_with_its_roles_only(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    sign_in(app, app.test_client(), "both", ("admin", "ra"))
    attach_everywhere(app, "both")
    with app.app_context():
        session = get_session()
        _token, secret = tokens.create(session, _user(app, "both"), "officer only", 1, ["ra"])
        session.commit()
    headers = {"Authorization": f"Bearer {secret}"}
    client = app.test_client()
    path = f"/api/v1/admin/requests/{number}/messages"
    assert client.get(path, headers=headers).status_code == 403
    assert client.post(path, json={"body": "x"}, headers=headers).status_code == 403
    officer = f"/api/v1/registration/requests/{number}/messages"
    assert client.post(officer, json={"body": "x"}, headers=headers).status_code == 201
