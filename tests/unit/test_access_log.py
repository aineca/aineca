# SPDX-License-Identifier: GPL-3.0-or-later
"""The access log keeps no secret of a one-time link."""

from __future__ import annotations

import ast
import datetime
import logging
import sys
from pathlib import Path

import pytest
from flask import Flask
from gunicorn.config import Config

from aineca import gunicorn_conf
from aineca.gunicorn_conf import AccessLogger
from aineca.logsecrets import HideSecrets, hide_secrets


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
