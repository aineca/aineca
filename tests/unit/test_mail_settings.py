# SPDX-License-Identifier: GPL-3.0-or-later
"""The mail server: from the configuration file, or from the web pages (ADR 0034)."""

from __future__ import annotations

import errno
import json
import smtplib
import ssl
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from flask import Flask
from flask.testing import FlaskClient
from redis.exceptions import RedisError
from rq import Queue
from rq.timeouts import JobTimeoutException
from werkzeug.test import TestResponse

from aineca import audit, mail, settings
from aineca.audit import personal
from aineca.blueprints._mail_labels import explain
from aineca.config import ConfigError, load_settings
from aineca.db import get_session
from aineca.jobs import DEFAULT_QUEUE, SERIALIZER, get_redis
from tests.conftest import api_headers, make_app, sign_in
from tests.pki import make_ca
from tests.smtp import Mailbox, mail_server, run_jobs, start_worker, stop_workers

PAGE = "/admin/settings"
FORM = {
    "host": "smtp.example.org",
    "port": "587",
    "security": "starttls",
    "username": "",
    "sender": "AINECA <pki@example.org>",
}


@pytest.fixture
def mailbox() -> Iterator[Mailbox]:
    with mail_server() as found:
        yield found


@pytest.fixture
def app(db_app: Flask) -> Flask:
    """The configuration file names no mail server."""
    db_app.config.update(WTF_CSRF_ENABLED=False, PUBLIC_URL="https://pki.example.org")
    return db_app


@pytest.fixture
def admin(app: Flask) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, "root", ("admin",))
    start_worker(app)
    return client


def _text(client: FlaskClient) -> str:
    return client.get(PAGE).get_data(as_text=True)


def _try(client: FlaskClient, to: str = "root@example.org") -> TestResponse:
    return client.post("/admin/settings/test-mail", data={"to": to})


def _server(app: Flask) -> mail.Server | None:
    with app.app_context():
        return mail.server(get_session())


# The configuration file --------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({"SMTP_PASSWORD": "b"}, "SMTP_PASSWORD needs SMTP_HOST, or SMTP_PASSWORD_HOST"),
        ({"SMTP_PASSWORD_HOST": "smtp.example.org"}, "SMTP_PASSWORD needs"),
        (
            {
                "SMTP_HOST": "smtp.example.org",
                "SMTP_PASSWORD_HOST": "smtp.example.org",
                "MAIL_FROM": "pki@example.org",
            },
            "does not go with SMTP_HOST",
        ),
        ({"SMTP_PASSWORD": "été", "SMTP_PASSWORD_HOST": "smtp.example.org"}, "ASCII"),
    ],
)
def test_bad_password_settings_are_refused(values: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        load_settings({"SECRET_KEY": "a-test-secret-of-at-least-32-bytes", **values}, {})


def test_a_password_for_the_web_settings_is_accepted() -> None:
    values = {"SMTP_PASSWORD": "b", "SMTP_PASSWORD_HOST": "smtp.example.org"}
    assert (
        load_settings({"SECRET_KEY": "a-test-secret-of-at-least-32-bytes", **values}, {})[
            "SMTP_PASSWORD"
        ]
        == "b"
    )


def test_the_file_wins_and_locks_the_page(app: Flask, admin: FlaskClient) -> None:
    assert admin.post("/admin/settings/mail", data=FORM).status_code == 303
    app.config.update(SMTP_HOST="file.example.org", MAIL_FROM="file@example.org")
    found = _server(app)
    assert found is not None
    assert (found.host, found.sender) == ("file.example.org", "file@example.org")
    page = _text(admin)
    assert "The configuration file sets this server" in page
    assert 'name="host"' not in page
    for path, data in (("/admin/settings/mail", FORM), ("/admin/settings/mail/remove", {})):
        refused = admin.post(path, data=data)
        assert refused.status_code == 409
        assert "change it there" in refused.get_data(as_text=True)


# The web pages -----------------------------------------------------------------------


def test_set_use_and_remove(app: Flask, admin: FlaskClient, mailbox: Mailbox) -> None:
    """A change applies to the next message, without a restart."""
    assert "cannot send e-mail yet" in _text(admin)
    form = {**FORM, "host": "LOCALHOST", "port": str(mailbox.port), "security": "none"}
    assert admin.post("/admin/settings/mail", data=form).status_code == 303
    page = _text(admin)
    assert 'value="localhost"' in page
    assert "AINECA &lt;pki@example.org&gt;" in page
    assert _try(admin).status_code == 303
    run_jobs(app)
    assert mailbox.last()[0] == "root@example.org"
    assert str(mailbox.messages[0]["From"]) == "AINECA <pki@example.org>"
    assert mailbox.logins == []
    assert "accepted by the server" in _text(admin)

    # Saving the same again changes nothing; another server starts afresh.
    admin.post("/admin/settings/mail", data=form)
    assert "accepted by the server" in _text(admin)
    admin.post("/admin/settings/mail", data=FORM)
    assert "none yet" in _text(admin)

    assert admin.post("/admin/settings/mail/remove").status_code == 303
    assert _server(app) is None
    assert _try(admin).status_code == 503
    with app.app_context():
        entries = audit.list_entries(get_session(), audit.EntryFilter(), 100)
        changes = [e for e in reversed(entries) if e.target == "setting:mail_server"]
    assert [(e.actor, e.action) for e in changes] == [("root", "settings.change")] * 3
    assert changes[0].details["before"] is None
    assert changes[1].details["after"]["host"] == "smtp.example.org"
    assert changes[2].details["after"] is None
    # The login and the sender may be a person's: kept apart from the chain.
    with app.app_context():
        for entry in changes:
            text = json.dumps(entry.details)
            shown = personal.reveal(get_session(), entry.action, entry.details)
            for item in shown:
                assert item.value is not None
                assert item.value not in text
        first = personal.reveal(get_session(), changes[0].action, changes[0].details)
    # An empty login is no one's: only the sender is.
    assert [(item.field, item.when) for item in first] == [("sender", "after")]
    assert "pki@example.org" not in json.dumps([entry.details for entry in changes])


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"host": ""}, "host name or an IP address"),
        ({"host": "smtp example"}, "host name or an IP address"),
        ({"host": "smtp.example.org:25"}, "host name or an IP address"),
        ({"host": "https://smtp.example.org"}, "host name or an IP address"),
        ({"port": "0"}, "between 1 and 65535"),
        ({"port": "65536"}, "between 1 and 65535"),
        ({"port": "²"}, "between 1 and 65535"),
        ({"security": "plain"}, "how the connection is encrypted"),
        ({"security": "none"}, "Only a relay on this machine"),
        ({"host": "localhost", "security": "none", "username": "a"}, "never sent without"),
        ({"username": "é"}, "unaccented"),
        ({"username": "aineca"}, "holds no password for this server"),
        ({"sender": "AINECA"}, "The sender must be an address"),
        ({"sender": "a@example.org, b@example.org"}, "The sender must be an address"),
    ],
)
def test_bad_values_are_refused_and_shown_again(
    app: Flask, admin: FlaskClient, changes: dict[str, str], message: str
) -> None:
    refused = admin.post("/admin/settings/mail", data={**FORM, "port": "2525", **changes})
    assert refused.status_code == 400
    page = refused.get_data(as_text=True)
    assert message in page
    if "port" not in changes:
        assert 'value="2525"' in page
    assert _server(app) is None


@pytest.mark.parametrize("sender", ["a@example.org\nBcc: b@example.org", "A\nB <a@example.org>"])
def test_a_sender_is_one_line(app: Flask, admin: FlaskClient, sender: str) -> None:
    refused = admin.post("/admin/settings/mail", data={**FORM, "port": "2525", "sender": sender})
    assert refused.status_code == 400
    assert "sender" in refused.get_data(as_text=True)
    assert _server(app) is None
    with app.app_context(), pytest.raises(mail.MailSettingError):
        mail.check(
            host="smtp.example.org", port=25, security="starttls", username="", sender=sender
        )


@pytest.mark.parametrize(
    ("typed", "host", "sender", "written"),
    [
        (" SMTP.Example.org ", "smtp.example.org", "PKI@Example.org", "pki@example.org"),
        ("192.0.2.1", "192.0.2.1", '"Dupont, Max" <a@b.fr>', '"Dupont, Max" <a@b.fr>'),
        ("2001:DB8::1", "2001:db8::1", "Autorité <a@b.fr>", "Autorité <a@b.fr>"),
        ("smtp.café.fr", "smtp.xn--caf-dma.fr", "a@b.fr", "a@b.fr"),
    ],
)
def test_values_are_written_in_one_way(typed: str, host: str, sender: str, written: str) -> None:
    with make_app().app_context():
        found = mail.check(host=typed, port=25, security="tls", username="", sender=sender)
        assert (found.host, found.sender) == (host, written)
        again = mail.check(host=host, port=25, security="tls", username="", sender=found.sender)
        assert again == found


def test_only_administrators_choose_the_server(app: Flask) -> None:
    client = app.test_client()
    sign_in(app, client, "olga", ("ra", "ca", "auditor"))
    assert client.post("/admin/settings/mail", data=FORM).status_code == 403
    assert client.post("/admin/settings/mail/remove").status_code == 403
    headers = api_headers(app, "carl", ("ra", "ca", "auditor"))
    body = {"mail": {"host": "smtp.example.org", "sender": "a@example.org"}}
    assert client.patch("/api/v1/settings", json=body, headers=headers).status_code == 403


# The password ------------------------------------------------------------------------


@pytest.fixture
def tls_mailbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Mailbox]:
    """A server at localhost whose certificate this machine trusts."""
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
    trusting = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trusting.check_hostname = False  # the test certificate has no such name
    trusting.load_verify_locations(tmp_path / "cert.pem")
    monkeypatch.setattr(ssl, "create_default_context", lambda: trusting)
    with mail_server(context) as found:
        yield found


def test_the_password_goes_to_its_server_only(
    app: Flask, admin: FlaskClient, tls_mailbox: Mailbox
) -> None:
    app.config.update(SMTP_PASSWORD="s3same", SMTP_PASSWORD_HOST="localhost")
    form = {**FORM, "security": "tls", "port": str(tls_mailbox.port), "username": "aineca"}
    # The same machine under another name is another server.
    refused = admin.post("/admin/settings/mail", data={**form, "host": "127.0.0.1"})
    assert refused.status_code == 400
    assert admin.post("/admin/settings/mail", data={**form, "host": "localhost"}).status_code == 303
    assert _try(admin).status_code == 303
    run_jobs(app)
    assert tls_mailbox.logins == [("aineca", "s3same")]
    assert len(tls_mailbox.messages) == 1
    assert "s3same" not in _text(admin)

    # The file now keeps the password for another server: nothing goes out.
    app.config["SMTP_PASSWORD_HOST"] = "smtp.example.org"
    assert "holds no password for localhost" in _text(admin)
    assert _try(admin).status_code == 503
    with app.app_context(), pytest.raises(mail.MailNotConfiguredError):
        mail.send(mail.server(get_session()), "a@example.org", "Subject", "Text")
    assert len(tls_mailbox.logins) == 1


# Finding out what is wrong -----------------------------------------------------------


def _use(app: Flask, **changes: Any) -> None:
    values = {
        "host": "localhost",
        "port": 25,
        "security": "none",
        "username": "",
        "sender": "pki@example.org",
        **changes,
    }
    with app.app_context():
        session = get_session()
        mail.configure(session, actor="tests", value=mail.Server(**values))
        session.commit()


def test_a_stopped_worker_is_shown(app: Flask, admin: FlaskClient, mailbox: Mailbox) -> None:
    _use(app, port=mailbox.port)
    command = "systemctl enable --now aineca-worker"
    assert command not in _text(admin)
    stop_workers(app)
    assert command in _text(admin)
    refused = _try(admin)
    assert refused.status_code == 503
    assert "the job worker is not running" in refused.get_data(as_text=True)
    headers = api_headers(app, "root", ("admin",))
    found = app.test_client().get("/api/v1/settings", headers=headers).json
    assert found["worker_running"] is False


def test_a_valkey_out_of_reach_is_shown(app: Flask, admin: FlaskClient) -> None:
    def lost() -> bool:
        raise RedisError

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("aineca.jobs.worker_running", lost)
        assert "the job queue (Valkey) is out of reach" in _text(admin)


def test_the_trial_is_followed_to_its_outcome(
    app: Flask, admin: FlaskClient, mailbox: Mailbox
) -> None:
    _use(app, port=mailbox.port)
    path = "/admin/settings/test-mail"
    assert admin.get(path).get_data(as_text=True) == ""
    assert _try(admin, "nobody").status_code == 400
    assert _try(admin, "max@example.org").status_code == 303
    waiting = admin.get(path).get_data(as_text=True)
    assert "hx-get" in waiting
    run_jobs(app)
    done = admin.get(path).get_data(as_text=True)
    assert "The server accepted the test message for max@example.org" in done
    assert "hx-get" not in done
    # A test is tried once, and shows the server's own words.
    mailbox.recipient_answer = "550 no such user max@example.org"
    _try(admin, "max@example.org")
    run_jobs(app)
    assert "550 no such user max@example.org" in admin.get(path).get_data(as_text=True)
    with app.app_context():
        session = get_session()
        assert settings.get(session, settings.MAIL_STATUS)["detail"] == "550"
        queue = Queue(DEFAULT_QUEUE, connection=get_redis(), serializer=SERIALIZER)
        assert len(queue.scheduled_job_registry) == 0
        # No answer for too long: the page stops waiting.
        late = {**settings.get(session, settings.MAIL_TRIAL), "outcome": None}
        settings.put(session, settings.MAIL_TRIAL, {**late, "at": "2026-01-01T00:00:00+00:00"})
        session.commit()
    stuck = admin.get(path).get_data(as_text=True)
    assert "journalctl -u aineca-worker" in stuck
    assert "hx-get" not in stuck


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"port": 1}, "refuses connections on port 1"),
        ({"host": "nowhere.invalid", "security": "tls"}, "cannot find the server nowhere.invalid"),
        ({"security": "starttls"}, "does not offer STARTTLS"),
        ({"security": "tls"}, "choose STARTTLS instead of TLS"),
    ],
)
def test_the_cause_is_explained(
    app: Flask, admin: FlaskClient, mailbox: Mailbox, changes: dict[str, Any], message: str
) -> None:
    _use(app, **{"port": mailbox.port, **changes})
    assert _try(admin).status_code == 303
    run_jobs(app)
    page = _text(admin)
    assert page.count(message) == 2  # the test, and the last message


def test_a_worker_with_an_older_file_is_told_apart(
    app: Flask, admin: FlaskClient, mailbox: Mailbox
) -> None:
    """The file changed and only the web application was restarted."""
    new = {"SMTP_HOST": "new.example.org", "MAIL_FROM": "pki@example.org"}
    for old in ("", "127.0.0.1"):
        app.config.update(new)
        assert _try(admin).status_code == 303
        app.config.update(SMTP_HOST=old, SMTP_PORT=mailbox.port, SMTP_SECURITY="none")
        run_jobs(app)
        app.config.update(new, SMTP_PORT=587, SMTP_SECURITY="starttls")
        assert "Restart aineca-worker" in _text(admin)
    assert mailbox.messages == []


_REPLY = (535, b"5.7.8 refused for a@example.org")


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (mail.MailNotConfiguredError("x"), "config"),
        (TimeoutError("timed out"), "timeout"),
        (smtplib.SMTPServerDisconnected("Connection unexpectedly closed: timed out"), "timeout"),
        (smtplib.SMTPServerDisconnected("Connection unexpectedly closed"), "closed"),
        (ConnectionResetError(), "closed"),
        (JobTimeoutException("Task exceeded maximum timeout value"), "timeout"),
        (OSError(errno.EHOSTUNREACH, "No route to host"), "unreachable"),
        (smtplib.SMTPAuthenticationError(*_REPLY), "login"),
        (smtplib.SMTPSenderRefused(*_REPLY, "a@example.org"), "sender"),
        (smtplib.SMTPRecipientsRefused({"a@example.org": _REPLY}), "recipient"),
        (smtplib.SMTPDataError(*_REPLY), "reply"),
        (smtplib.SMTPNotSupportedError("SMTP AUTH extension not supported"), "no-login"),
        (OSError("odd a@example.org"), ""),
    ],
)
def test_errors_are_named_without_addresses(error: Exception, expected: str) -> None:
    code, detail, _words = mail.diagnose(error)
    assert code == expected
    assert "@" not in detail
    with make_app().test_request_context():
        assert explain({"ok": False, "code": code, "detail": detail, "host": "h", "port": 1})


def test_what_an_earlier_version_recorded_is_shown() -> None:
    with make_app().test_request_context():
        assert explain({"ok": False, "error": "gaierror"}) == "not sent: gaierror"


# The API -----------------------------------------------------------------------------


def test_api(app: Flask) -> None:
    client, headers = app.test_client(), api_headers(app, "root", ("admin",))
    path = "/api/v1/settings"

    def patch(body: dict[str, Any]) -> Any:
        return client.patch(path, json=body, headers=headers)

    before = client.get(path, headers=headers).json
    assert (before["mail"], before["mail_from_file"], before["mail_ready"]) == (None, False, False)
    server = {"host": "smtp.example.org", "sender": "pki@example.org"}
    # Both changes or none.
    assert patch({"self_registration": True}).status_code == 409
    assert patch({"mail": {**server, "port": 0}, "self_registration": True}).status_code == 422
    assert patch({"mail": {**server, "security": "plain"}}).status_code == 422
    changed = patch({"mail": server, "self_registration": True})
    assert changed.status_code == 200
    assert changed.json["mail"] == {
        **server,
        "port": 587,
        "security": "starttls",
        "username": "",
    }
    assert (changed.json["mail_ready"], changed.json["self_registration"]) == (True, True)
    assert patch({"mail": None, "self_registration": True}).status_code == 409
    assert client.get(path, headers=headers).json["mail"] is not None
    assert patch({"mail": None}).json["mail"] is None
    app.config.update(SMTP_HOST="file.example.org", MAIL_FROM="file@example.org")
    assert patch({"mail": server}).status_code == 409


# The portal --------------------------------------------------------------------------


def test_the_portal_stays_up_without_its_database() -> None:
    for url in ("", "postgresql+psycopg://nobody@localhost:1/none"):
        page = make_app(DATABASE_URL=url).test_client().get("/")
        assert page.status_code == 200
        assert "/register/" not in page.get_data(as_text=True)


def test_a_stored_server_is_a_setting(app: Flask, admin: FlaskClient) -> None:
    admin.post("/admin/settings/mail", data=FORM)
    with app.app_context():
        stored = settings.get(get_session(), settings.MAIL_SERVER)
    assert stored == {**FORM, "port": 587}
