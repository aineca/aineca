# SPDX-License-Identifier: GPL-3.0-or-later
"""The access log keeps no secret of a one-time link."""

from __future__ import annotations

import ast
import datetime
import json
import logging
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from flask import Flask
from gunicorn.config import Config

from aineca import gunicorn_conf, logjson
from aineca.gunicorn_conf import AccessLogger
from aineca.logjson import JsonFormatter
from aineca.logsecrets import HideSecrets, hide_secrets
from tests.conftest import gunicorn_arbiter


@pytest.mark.parametrize(
    ("line", "kept"),
    [
        ("GET /setup/s3cr3t HTTP/1.1", "GET /setup/[hidden] HTTP/1.1"),
        ("POST /setup/s3cr3t/totp HTTP/1.1", "POST /setup/[hidden]/totp HTTP/1.1"),
        ("GET /register/s3cr3t?x=1 HTTP/1.1", "GET /register/[hidden]?x=1 HTTP/1.1"),
        (
            "https://pki.example.org/account/email/s3cr3t",
            "https://pki.example.org/account/email/[hidden]",
        ),
        ("GET /register/sent HTTP/1.1", "GET /register/sent HTTP/1.1"),
        ("GET /register/ HTTP/1.1", "GET /register/ HTTP/1.1"),
        ("POST /account/email HTTP/1.1", "POST /account/email HTTP/1.1"),
        ("GET /ra/requests/12 HTTP/1.1", "GET /ra/requests/12 HTTP/1.1"),
        ("GET /%73etup/s3cr3t HTTP/1.1", "GET /setup/[hidden] HTTP/1.1"),
        ("GET /setup%2Fs3cr3t HTTP/1.1", "GET /setup/[hidden] HTTP/1.1"),
        ("GET /account/%65mail/s3cr3t HTTP/1.1", "GET /account/email/[hidden] HTTP/1.1"),
        ("GET //setup//s3cr3t HTTP/1.1", "GET //setup//[hidden] HTTP/1.1"),
        ("GET /register//s3cr3t HTTP/1.1", "GET /register//[hidden] HTTP/1.1"),
        ("GET /SETUP/s3cr3t HTTP/1.1", "GET /SETUP/[hidden] HTTP/1.1"),
        ("GET /register/sentinel HTTP/1.1", "GET /register/[hidden] HTTP/1.1"),
        ("GET /ra/?q=%2F HTTP/1.1", "GET /ra/?q=%2F HTTP/1.1"),
    ],
)
def test_secrets_are_hidden(line: str, kept: str) -> None:
    assert hide_secrets(line) == kept


def test_the_log_line_hides_them_in_the_address_and_the_referrer() -> None:
    class Response:
        status = "200 OK"
        sent = 10
        headers = (("Location", "/setup/s3cr3t-value/factor"),)

    environ = {
        "REQUEST_METHOD": "GET",
        "RAW_URI": "/setup/s3cr3t-value",
        "PATH_INFO": "/setup/s3cr3t-value",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "HTTP_REFERER": "https://pki.example.org/account/email/an0ther-s3cr3t",
    }
    request = {"Referer": "https://pki.example.org/register/s3cr3t-too"}
    atoms = AccessLogger(Config()).atoms(Response(), request, environ, datetime.timedelta(0))
    assert "s3cr3t" not in " ".join(str(value) for value in atoms.values())


def test_the_error_log_hides_them() -> None:
    try:
        raise RuntimeError("failed on /setup/s3cr3t-value/totp")
    except RuntimeError:
        record = logging.LogRecord(
            "aineca",
            logging.ERROR,
            __file__,
            1,
            "Exception on %s [%s]",
            ("/setup/s3cr3t-value/totp", "POST"),
            sys.exc_info(),
        )
    assert HideSecrets().filter(record)
    text = logging.Formatter().format(record)
    assert "s3cr3t" not in text
    assert "Exception on /setup/[hidden]/totp [POST]" in text


def test_every_log_is_cleaned(app: Flask) -> None:
    assert any(isinstance(f, HideSecrets) for f in app.logger.filters)
    # The mTLS listener's settings need its certificates to load: read them instead.
    mtls = ast.parse(Path(gunicorn_conf.__file__).with_name("gunicorn_mtls_conf.py").read_text())
    exported = next(
        node.value
        for node in mtls.body
        if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "__all__"
    )
    assert "logger_class" in ast.literal_eval(exported)
    logger = AccessLogger(Config())
    assert any(isinstance(f, HideSecrets) for f in logger.error_log.filters)


# JSON lines ---------------------------------------------------------------------


def _record(message: str, *args: object, exc_info: Any = None) -> logging.LogRecord:
    return logging.LogRecord("aineca.test", logging.WARNING, __file__, 1, message, args, exc_info)


def test_a_log_line_is_one_json_object() -> None:
    formatter = JsonFormatter("aineca-web")
    text = formatter.format(_record("user %s signed in", "ana\nERROR forged line\x1b[31m é"))
    assert "\n" not in text
    assert text.isascii()
    line = json.loads(text)
    assert line["message"] == "user ana\nERROR forged line\x1b[31m é signed in"
    assert line["level"] == "warning"
    assert line["service"] == "aineca-web"
    assert line["logger"] == "aineca.test"
    assert line["time"].endswith("Z")
    assert datetime.datetime.fromisoformat(line["time"])


def test_a_failure_brings_its_traceback() -> None:
    try:
        raise RuntimeError("no")
    except RuntimeError:
        record = _record("it failed", exc_info=sys.exc_info())
    line = json.loads(JsonFormatter().format(record))
    assert "RuntimeError: no" in line["exception"]


def test_the_services_log_json_without_secrets(capsys: pytest.CaptureFixture[str]) -> None:
    logjson.setup("aineca-worker")
    logjson.setup("aineca-worker")
    logging.getLogger("aineca.jobs").info("sent the link /setup/s3cr3t-value")
    logging.getLogger("aineca.jobs").debug("not written")
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 1
    line = json.loads(lines[0])
    assert line["service"] == "aineca-worker"
    assert line["message"] == "sent the link /setup/[hidden]"


@pytest.fixture
def gunicorn_logger() -> Iterator[Callable[[], AccessLogger]]:
    """Gunicorn's logger as the web service sets it up; its handlers removed after."""

    def make() -> AccessLogger:
        config = Config()
        config.set("accesslog", "-")
        config.set("proc_name", "aineca-web")
        return AccessLogger(config)

    yield make
    for name in ("gunicorn.access", "gunicorn.error"):
        found = logging.getLogger(name)
        for handler in found.handlers[:]:
            if getattr(handler, "_gunicorn", False):
                found.removeHandler(handler)


def test_the_access_log_gives_the_request_apart(
    capsys: pytest.CaptureFixture[str], gunicorn_logger: Callable[[], AccessLogger]
) -> None:
    class Response:
        status = "200 OK"
        sent = 10
        headers = ()

    logger = gunicorn_logger()
    environ = {
        "REQUEST_METHOD": "GET",
        "RAW_URI": "/setup/s3cr3t-value?lang=fr",
        "PATH_INFO": "/setup/s3cr3t-value",
        "QUERY_STRING": "lang=fr",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "REMOTE_ADDR": "192.0.2.7",
        "HTTP_REFERER": "https://pki.example.org/register/an0ther-s3cr3t",
        "aineca.peer_addr": "127.0.0.1",
        "aineca.forwarded_for": "192.0.2.7",
    }
    request = {"Referer": "https://pki.example.org/register/an0ther-s3cr3t"}
    logger.access(Response(), request, environ, datetime.timedelta(milliseconds=12))
    logger.access(Response(), request, {**environ, "PATH_INFO": "/pki/ocsp"}, datetime.timedelta(0))
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1  # OCSP requests are not logged
    line = json.loads(lines[0])
    assert line["service"] == "aineca-web"
    assert line["logger"] == "gunicorn.access"
    assert "s3cr3t" not in lines[0]
    fields = line["request"]
    assert fields["method"] == "GET"
    assert fields["path"] == "/setup/[hidden]"
    assert fields["referrer"] == "https://pki.example.org/register/[hidden]"
    assert fields["status"] == 200
    assert fields["duration_ms"] == 12.0
    assert fields["peer"] == "127.0.0.1"
    assert fields["forwarded_for"] == "192.0.2.7"


def test_the_error_log_is_json_without_secrets(
    capsys: pytest.CaptureFixture[str], gunicorn_logger: Callable[[], AccessLogger]
) -> None:
    logger = gunicorn_logger()
    try:
        raise RuntimeError("failed on /setup/s3cr3t-value")
    except RuntimeError:
        logger.exception("Error handling request /setup/s3cr3t-value")
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 1
    assert "s3cr3t" not in lines[0]
    line = json.loads(lines[0])
    assert line["logger"] == "gunicorn.error"
    assert line["message"] == "Error handling request /setup/[hidden]"
    assert "RuntimeError: failed on /setup/[hidden]" in line["exception"]


def test_a_record_is_written_once(capsys: pytest.CaptureFixture[str], app: Flask) -> None:
    logjson.setup("aineca-web")
    app.logger.warning("once")
    logging.getLogger("rq.worker").warning("once too")
    lines = capsys.readouterr().err.splitlines()
    assert [json.loads(text)["message"] for text in lines] == ["once", "once too"]


def test_a_wrong_log_call_never_fails_the_caller() -> None:
    logjson.setup("aineca-worker")
    logging.raiseExceptions = False  # the handler reports it on standard error otherwise
    try:
        logging.getLogger("aineca.test").warning("two %s %s", 1)  # noqa: PLE1206 - on purpose
    finally:
        logging.raiseExceptions = True


def test_an_unknown_log_level_is_refused() -> None:
    with pytest.raises(SystemExit, match="aineca-web: unknown log level 'verbose'"):
        gunicorn_conf.on_starting(gunicorn_arbiter("verbose"))
