# SPDX-License-Identifier: GPL-3.0-or-later
"""Hostile data sent to everything that reads data from outside.

Each test runs for about a second, always with the same changes. To look for
new faults, run longer and with other changes:

    TEST_FUZZ_SECONDS=600 TEST_FUZZ_SEED=7 pytest tests/unit/test_fuzz.py
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.parse
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import ocsp
from flask import Flask, got_request_exception
from flask.testing import FlaskClient
from rq import Queue
from sqlalchemy import select

from aineca import audit, authorities, inputs, manage, readx509, revocation
from aineca.audit import chain
from aineca.auth import accounts, mtls, webauthn
from aineca.config import ConfigError, load_settings
from aineca.db import get_session
from aineca.jobs import SERIALIZER, get_redis
from aineca.jobs.names import signer_queue
from aineca.keystore import KeyStoreError
from aineca.keystore.software import METADATA, SoftwareKeyStore
from aineca.models.auth import ClientCertificate
from aineca.models.pki import ProfileVersion
from aineca.models.ra import Certificate, CertificateRequest
from aineca.profiles import ProfileError, ca, identity, templates
from aineca.signer import ALLOWED_FUNCTIONS, jobs, service
from aineca.signer import main as signer_main
from aineca.signer.certificates import CertificateError
from tests import fuzzing
from tests.conftest import api_headers, fingerprint_of, register_certificate, sign_in
from tests.pki import make_ca
from tests.registration import (
    STORE,
    SignerStore,
    add_profile,
    allow,
    approve,
    attach_everywhere,
    file_request,
    install,
    run_signer,
    signer_store,
)

SECONDS = float(os.environ.get("TEST_FUZZ_SECONDS", "0"))
SEED = int(os.environ.get("TEST_FUZZ_SEED", "1"))
ROLES = ("admin", "ca", "ra", "auditor", "subscriber")
KEY = ec.generate_private_key(ec.SECP384R1())
services = pytest.mark.services
# What a line of a command line may be; the system refuses NUL there.
WORDS = [*(t for t in fuzzing.TEXTS if "\0" not in t), "\udcff", "-", "--", "%s"]

pytestmark = [
    pytest.mark.filterwarnings("ignore:Attribute's length"),
    pytest.mark.filterwarnings("ignore:Parsed a serial number"),
    pytest.mark.filterwarnings("ignore:The parsed certificate contains"),
]


def _rounds(runs: int) -> Iterator[random.Random]:
    """The same changes at every run, or other ones for as long as asked."""
    rng = random.Random(SEED)  # noqa: S311 (the same tests every time)
    end = time.monotonic() + SECONDS
    done = 0
    while time.monotonic() < end if SECONDS else done < runs:
        done += 1
        yield rng


def _signed(rng: random.Random, der: bytes) -> bytes:
    """A changed file, whose signature is right more often than not."""
    while True:
        with contextlib.suppress(ValueError):
            if rng.random() < 0.9:
                return fuzzing.change_signed(rng, der, KEY)
            return fuzzing.change_bytes(rng, der)


def _pem(kind: str, der: bytes) -> bytes:
    return (
        f"-----BEGIN {kind}-----\n{base64.encodebytes(der).decode()}-----END {kind}-----\n".encode()
    )


# Parsers ------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def targets(tmp_path_factory: pytest.TempPathFactory) -> dict[str, fuzzing.Target]:
    return fuzzing.targets(
        {**templates.content("tls-server"), "title": "Web"},
        {**ca.template("root"), "title": "Root"},
        tmp_path_factory.mktemp("fuzz"),
    )


NAMES = (
    "csr", "crl", "certificate", "ca-profile-file", "profile", "ca-name", "offline-log",
    "passkey", "syslog-settings", "settings-file", "forwarded-headers", "syslog-message",
    "key-file", "key-store", "markdown", "texts", "job-data", "origin",
    "proof-signature",
    "headers",
    "signer-settings",
    "token-names",
)  # fmt: skip


@pytest.mark.parametrize("name", NAMES)
def test_parsers_refuse_and_never_fail(targets: dict[str, fuzzing.Target], name: str) -> None:
    """Only the expected error comes out, and what is accepted follows the rules."""
    assert set(targets) == set(NAMES)
    target = targets[name]
    pool = list(target.seeds)
    assert target.run(pool[0]), "the file to start from must be accepted"
    accepted = 0
    for rng in _rounds(600):
        try:
            data = target.change(rng, rng.choice(pool))
        except ValueError:  # it no longer comes apart
            continue
        if target.run(data):
            accepted += 1
            if len(pool) < 100 and len(data) < 20_000:
                pool.append(data)
    assert accepted, "no changed file was accepted: the test looks at nothing"


# The web application ------------------------------------------------------------------


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SignerStore]:
    with signer_store(tmp_path_factory.mktemp("signer") / "store") as made:
        yield made


@pytest.fixture
def app(db_app: Flask, keys: SignerStore) -> Iterator[Flask]:
    db_app.config.update(
        WTF_CSRF_ENABLED=False,
        PUBLIC_URL="https://pki.example.org",
        VALIDATION_URL="http://pki.example.org",
        PROPAGATE_EXCEPTIONS=False,
    )
    db_app.testing = False
    install(db_app, keys)
    add_profile(db_app)
    open_rules = {**fuzzing.OPEN, "domains": [], "extended_key_usage": ["client_auth"]}
    add_profile(db_app, "open", **open_rules)
    for name in ("tester", "robot"):
        sign_in(db_app, db_app.test_client(), name, ROLES)
        attach_everywhere(db_app, name)
        allow(db_app, name, ["web", "open"])
    yield db_app
    service.detach()


@pytest.fixture
def failures(app: Flask) -> Iterator[list[str]]:
    """What made the application answer with an error page."""
    seen: list[str] = []

    def note(_sender: Flask, exception: Exception, **_more: Any) -> None:
        seen.append(repr(exception))

    with got_request_exception.connected_to(note, app):
        yield seen


def _client(app: Flask) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, "tester", ROLES)
    return client


@services
def test_files_sent_to_the_pages(app: Flask, failures: list[str]) -> None:
    app.config["MTLS_BIND"] = "[::]:8443"  # the account page then offers certificates
    client, headers = _client(app), api_headers(app, "robot", ROLES)
    root = make_ca("Offline", key=KEY)
    der = root.certificate.public_bytes(Encoding.DER)
    csr = fuzzing._csr(KEY, "CN=www.example.org,O=Org,C=FR", x509.DNSName("www.example.org"))
    crl = fuzzing.sample_crl(root.certificate, KEY)
    form = {
        "name": "offline",
        "certificate": (io.BytesIO(root.pem), "root.pem"),
        "sha256": fingerprint_of(root.pem),
    }
    assert client.post("/ca/import", data=form).status_code == 303

    def api_request(data: bytes) -> Any:
        body = {"profile": "open", "csr": _pem("CERTIFICATE REQUEST", data).decode()}
        return app.test_client().post("/api/v1/my/requests", json=body, headers=headers)

    def web_request(data: bytes) -> Any:
        body = {"profile": "open", "csr": _pem("CERTIFICATE REQUEST", data).decode()}
        return client.post("/my/requests/new", data=body)

    def upload(path: str, field: str, **more: str) -> Callable[[bytes], Any]:
        return lambda data: client.post(path, data={**more, field: (io.BytesIO(data), "file")})

    ways = [
        (csr, api_request),
        (csr, web_request),
        (der, lambda data: register_certificate(client, data, KEY)),
        (crl, upload("/ca/authorities/offline/crl", "crl")),
    ]
    answers = set()
    for number, rng in enumerate(_rounds(250)):
        ways[4:] = [(der, upload("/ca/import", "certificate", name=f"ca-{number}"))]
        seed, send = rng.choice(ways)
        data = _signed(rng, seed)
        status = send(data).status_code
        answers.add(status)
        assert status < 500, (failures, base64.b64encode(data))
    assert answers >= {201, 303, 400, 422}
    # What was accepted can be shown, and shows as it is.
    for page in ("/account/", "/ca/", "/my/", "/ra/", "/ca/authorities/offline"):
        assert client.get(page).status_code == 200
    with app.app_context():
        for row in get_session().scalars(select(ClientCertificate)):
            assert inputs.is_line(row.subject)
            assert inputs.is_line(row.issuer)


HEADERS = ("Accept", "Accept-Language", "Authorization", "Cookie", "Content-Type", "If-None-Match",
           "If-Modified-Since", "Range", "Host", "X-Forwarded-For", "X-Forwarded-Proto", "Origin",
           "Referer", "HX-Request", "HX-Target", "User-Agent", "Content-Length", "If-Match",
           "Transfer-Encoding", "X-HTTP-Method-Override")  # fmt: skip
VALUES = (b"text/html;q=0.8,*/*;q=0.1", b"fr-FR,fr;q=0.9", b"Bearer aineca_xxx", b"Basic YTpi",
          b"session=abc; lang=fr", b"multipart/form-data; boundary=x", b'"abc", W/"d"',
          b"application/json; charset=utf-16", b"Tue, 15 Dec 2026 10:00:00 GMT", b"bytes=0-5",
          b"pki.example.org:99999", b"..")  # fmt: skip
PART = (b'--x\r\nContent-Disposition: form-data; name="csr"; filename="a"\r\n'
        b"Content-Type: text/plain\r\n\r\nabc\r\n--x--\r\n")  # fmt: skip
DOCUMENT = b'{"username":"a","name":"b","content":{"a":[1]},"csr":"x","days":3}'


def _body(rng: random.Random) -> dict[str, Any]:
    kind = rng.randrange(3)
    if kind == 0:
        data, mimetype = fuzzing.change_bytes(rng, PART), "multipart/form-data; boundary=x"
    elif kind == 1:
        data, mimetype = fuzzing.change_json_bytes(rng, DOCUMENT), "application/json"
    else:
        data = fuzzing.change_bytes(
            rng, b"username=a&csr=b&name=%41&comment=" + rng.choice(fuzzing.BYTES)
        )
        mimetype = "application/x-www-form-urlencoded"
    return {"data": data, "content_type": mimetype}


@services
def test_addresses_headers_and_bodies(app: Flask, failures: list[str]) -> None:
    client, headers = _client(app), api_headers(app, "robot", ROLES)
    skipped = {"static", "auth.logout"}
    rules = [r for r in app.url_map.iter_rules() if r.endpoint not in skipped]
    for number, rng in enumerate(_rounds(2500)):
        if number % 300 == 0:
            sign_in(app, client, "tester", ROLES)
        rule = rng.choice(rules)
        method = rng.choice([*sorted((rule.methods or set()) - {"OPTIONS"}), "PUT"])
        odd = urllib.parse.quote(fuzzing.change_bytes(rng, b"abc"), safe="")
        parts = ["1", "web", "0", "issuing-classical", "x" * 300, odd]
        path = re.sub(r"<[^>]+>", lambda _: rng.choice(parts), rule.rule)  # noqa: B023
        sent = {
            rng.choice(HEADERS): re.sub(
                r"[\r\n]", "", fuzzing.change_bytes(rng, rng.choice(VALUES)).decode("latin-1")
            )[:8000]
            for _ in range(rng.randrange(4))
        }
        body = {} if method in {"GET", "HEAD"} else _body(rng)
        if body and "Content-Type" in sent:
            body["content_type"] = sent.pop("Content-Type")
        api = rule.rule.startswith("/api/")
        query = fuzzing.change_bytes(rng, b"page=1&q=a&lang=fr&before=9&from=2026-01-01")
        answer = (app.test_client() if api else client).open(
            path,
            method=method,
            headers={**headers, **sent} if api else sent,
            query_string=urllib.parse.quote(query, safe="=&+%")[:5000],
            **body,
        )
        # 503: no mail server is set.
        assert not failures, (method, path, sent, body)
        assert answer.status_code < 500 or answer.status_code == 503, (method, path, sent, body)


@services
def test_ocsp_requests(app: Flask, failures: list[str]) -> None:
    number = file_request(app, "tester", fuzzing.csr_pem(KEY))
    assert approve(app, number, "robot")
    run_signer(app)
    with app.app_context():
        row = get_session().scalars(select(Certificate)).one()
        builder = ocsp.OCSPRequestBuilder().add_certificate(
            x509.load_der_x509_certificate(row.certificate),
            x509.load_der_x509_certificate(row.authority.certificate),
            hashes.SHA1(),  # noqa: S303
        )
    question = builder.build().public_bytes(Encoding.DER)
    client = app.test_client()
    states = set()
    for rng in _rounds(800):
        (root,) = fuzzing.read_der(question)
        for _ in range(rng.choice([1, 1, 2, 4])):
            with contextlib.suppress(ValueError):
                fuzzing.change_der(rng, root)
        data = root.encode() if rng.random() < 0.8 else fuzzing.change_bytes(rng, question)
        if rng.random() < 0.5:
            answer = client.post("/pki/ocsp", data=data, content_type="application/ocsp-request")
        else:
            encoded = urllib.parse.quote(
                base64.b64encode(data).decode(), safe=rng.choice(["", "/+="])
            )
            answer = client.get(f"/pki/ocsp/{encoded[:7000]}")
        assert answer.status_code in {200, 404, 413}, (failures, data)
        if answer.status_code == 200:
            states.add(ocsp.load_der_ocsp_response(answer.data).response_status.name)
    assert states >= {"MALFORMED_REQUEST", "UNAUTHORIZED"}


# The signer ---------------------------------------------------------------------------


@services
def test_the_signer_does_not_believe_the_database(app: Flask) -> None:
    """Someone who can write in the database gets no certificate out of the rules."""
    csr = fuzzing.csr_pem(KEY)
    outcomes = set()
    for round_number, rng in enumerate(_rounds(60)):
        # Told apart by their comments, so that each round files its own.
        number = file_request(app, "tester", csr, comment=f"round {round_number}")
        approve(app, number, "robot")
        with app.app_context():
            session = get_session()
            request = session.get(CertificateRequest, number)
            assert request is not None
            version = session.get(ProfileVersion, request.profile_version_id)
            assert version is not None
            before = dict(version.content)
            what = rng.randrange(4)
            if what == 0:
                request.csr = _signed(rng, request.csr)
            elif what == 1:
                request.identity = fuzzing.change_json(rng, request.identity)
            elif what == 2:
                version.content = fuzzing.change_json(rng, version.content)
            else:
                request.days = rng.choice([0, -1, 10**9, 3])
            try:
                session.commit()
            except Exception:  # noqa: BLE001 (PostgreSQL refuses it first)
                session.rollback()
                continue
            try:
                jobs.issue_certificate(number)
                outcomes.add("issued")
            except (jobs.IssuanceError, ProfileError, CertificateError):
                outcomes.add("refused")
            version = session.get(ProfileVersion, request.profile_version_id)
            assert version is not None
            version.content = before
            session.commit()
    assert "refused" in outcomes
    with app.app_context():
        for row in get_session().scalars(select(Certificate)):
            certificate = x509.load_der_x509_certificate(row.certificate)
            constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
            assert not constraints.value.ca
            assert all(inputs.is_line(str(a.value)) for a in certificate.subject)


@services
def test_poisoned_jobs(app: Flask, tmp_path: Path) -> None:
    """Someone who can write in Valkey runs nothing, and the signer goes on."""
    mark = tmp_path / "mark"
    functions = [*sorted(ALLOWED_FUNCTIONS), "os.system", "aineca.signer.jobs.key_of", "a\nb"]
    with app.app_context():
        connection = get_redis()
        queue = Queue(signer_queue(STORE), connection=connection, serializer=SERIALIZER)
        sent = 0
        for rng in _rounds(40):
            if sent >= 200:
                break
            sent += 1
            values = [v for v in fuzzing.VALUES if not isinstance(v, float)]
            arguments = [rng.choice([1, f"touch {mark}", rng.choice(values)]) for _ in range(2)]
            with contextlib.suppress(ValueError):
                job = queue.enqueue_call(rng.choice(functions), args=arguments)
                if rng.random() < 0.5:
                    data = connection.hget(job.key, "data")
                    connection.hset(job.key, "data", fuzzing.change_bytes(rng, data))
    for _ in range(sent + 1):  # as systemd does, start again after a job RQ cannot read
        run_signer(app)
    with app.app_context():
        assert queue.count == 0
    assert not mark.exists()


# Files and command lines --------------------------------------------------------------


@services
def test_offline_logs(app: Flask, targets: dict[str, fuzzing.Target]) -> None:
    """What an import accepts is stored, and the chain still verifies."""
    target = targets["offline-log"]
    changed_and_taken = 0
    for rng in _rounds(150):
        data = target.change(rng, target.seeds[0]) if rng.random() < 0.9 else target.seeds[0]
        if rng.random() < 0.1:
            depth = rng.choice([40, 60, 900])
            data = b'{"action":"a","d":' + b"[" * depth + b"]" * depth + b"}"
        with app.app_context():
            session = get_session()
            try:
                result = audit.import_key_event_log(session, data, actor="tests", name="log")
                session.commit()
            except audit.LogImportError:
                session.rollback()
            else:
                changed_and_taken += data != target.seeds[0] and result.added > 0
    assert changed_and_taken, "no changed log was imported: the test looks at nothing"
    with app.app_context():
        assert not audit.verify(get_session()).problems


def _call(main: Callable[[list[str]], int], words: list[str]) -> tuple[Any, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            return main(words), out.getvalue()
        except SystemExit as exc:
            return exc.code, out.getvalue()


def _shows(code: Any, text: str) -> bool:
    """Nothing hidden, nor that a terminal obeys; argparse repeats its own words."""
    return code == 2 or all(inputs.is_line(line) for line in text.replace("\t", " ").split("\n"))


def _word(rng: random.Random, usual: str) -> str:
    return usual if rng.random() < 0.8 else rng.choice(WORDS)


def test_ceremony_command_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every path stays under ``tmp_path``, whatever the changes."""
    work = tmp_path / "work"
    work.mkdir()
    config = tmp_path / "aineca.toml"
    config.write_text(
        'demo_mode = true\naudit_syslog = "off"\n[keystores.root]\nbackend = "software"\n'
        f'directory = "{work}/root"\n'
    )
    monkeypatch.setenv("AINECA_CONFIG", str(config))
    monkeypatch.chdir(work)
    log = ["--audit-log", str(work / "events.jsonl")]
    profile = ca.ProfileFile("p", 1, ca.parse({**ca.template("root"), "title": "Root"})).dump()
    (work / "profile.json").write_bytes(profile)

    def ok(*words: str) -> None:
        code, text = _call(signer_main.main, [*log, *words])
        assert code == 0, text

    ok("init-store", "root", "--no-passphrase")
    ok("generate-key", "root", "k", "ec-p384")
    pem, crl = str(work / "root.pem"), str(work / "first.crl")
    ok("create-root", "root", "k", "--subject", "CN=R,O=o,C=FR", "--out", pem)
    ok("create-crl", "root", "k", "--issuer", pem, "--first", "--out", crl)
    shutil.copytree(work / "root", tmp_path / "store")
    csr = fuzzing._csr(KEY, "CN=Sub,O=o,C=FR")
    other = make_ca("Other", key=KEY).certificate.public_bytes(Encoding.DER)
    statuses = set()
    for number, rng in enumerate(_rounds(250)):
        monkeypatch.setattr("getpass.getpass", lambda _prompt: rng.choice(WORDS))  # noqa: B023
        monkeypatch.setattr("builtins.input", lambda _prompt: rng.choice(WORDS))  # noqa: B023
        shutil.rmtree(work / "root")
        shutil.copytree(tmp_path / "store", work / "root")
        request = csr if rng.random() < 0.3 else _signed(rng, csr)
        content = fuzzing.change_json_bytes(rng, profile)
        files = {
            "request.pem": _pem("CERTIFICATE REQUEST", request),
            "other.pem": _pem("CERTIFICATE", _signed(rng, other)),
            "broken.pem": fuzzing.change_bytes(rng, Path(pem).read_bytes()),
            "broken.crl": fuzzing.change_bytes(rng, Path(crl).read_bytes()),
            "changed.json": content,
        }
        for name, data in files.items():
            (work / name).write_bytes(data)
        every = [*files, "root.pem", "first.crl", "profile.json", "none", "root", "\udcff"]

        def path(usual: str, rng: random.Random = rng, every: list[str] = every) -> str:
            return str(work / (usual if rng.random() < 0.8 else rng.choice(every)))

        store, key = _word(rng, "root"), _word(rng, "k")
        name = "CN=A,O=o,C=FR"
        if rng.random() < 0.4:
            raw = fuzzing.change_bytes(rng, name.encode())
            name = raw.decode("utf-8", "surrogateescape").replace("\0", "")
        rules = rng.choice([
            [],
            ["--profile", path("profile.json"), "--profile-sha256",
             _word(rng, hashlib.sha256(profile).hexdigest())],
            ["--profile", path("changed.json"), "--profile-sha256",
             hashlib.sha256(content).hexdigest()],
        ])  # fmt: skip
        out = ["--out", str(work / f"out-{number}")]
        words = rng.choice([
            ["list-keys", store],
            ["generate-key", store, _word(rng, "label"), "ec-p384"],
            ["init-store", store],
            ["destroy-key", store, key, "--reason", _word(rng, "x"), "--confirm", _word(rng, "x")],
            ["create-root", store, key, "--subject", name, *rules, *out],
            ["create-request", store, key, "--subject", name, *rules, *out],
            ["sign-subordinate", store, key, "--issuer", path("root.pem"), "--request",
             path("request.pem"), "--request-sha256", hashlib.sha256(request).hexdigest(),
             "--years", _word(rng, "5"), *rules, *out],
            ["create-crl", store, key, "--issuer", path("root.pem"), "--previous",
             path(rng.choice(["first.crl", "broken.crl"])), "--revoke",
             path(rng.choice(["other.pem", "root.pem"])), "--days", _word(rng, "90"), *out],
        ])  # fmt: skip
        code, text = _call(signer_main.main, [*log, *words])
        assert code in {0, 1, 2}, words
        assert _shows(code, text), (words, text)
        statuses.add(code)
        _call(signer_main.main, ["__complete", _word(rng, "keys"), store])
    assert statuses == {0, 1, 2}


@services
def test_administration_command_line(app: Flask, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(manage, "_create_app", lambda: app)
    for number, rng in enumerate(_rounds(250)):
        user = _word(rng, rng.choice(["bob", f"user{number}"]))
        words = rng.choice([
            ["user", "create", user, "--role", _word(rng, "admin"), "--name", _word(rng, "Bob"),
             "--email", _word(rng, "b@example.org")],
            ["user", "update", user, "--role", _word(rng, "ra")],
            ["user", "update", user, "--disable"],
            ["user", "reset", user],
            ["user", "list"],
            ["audit", "status"],
            [_word(rng, "user"), _word(rng, "x")],
        ])  # fmt: skip
        code, text = _call(manage.main, words)
        assert code in {None, 0, 1, 2}, words
        assert _shows(code, text), (words, text)
    with app.app_context():
        assert accounts.find(get_session(), "bob") is not None


# The web server -----------------------------------------------------------------------


def _ask(port: int, data: bytes) -> bytes:
    """The start of the answer to raw bytes, if there is one."""
    with socket.create_connection(("127.0.0.1", port), 5) as sock:
        sock.settimeout(5)
        try:
            sock.sendall(data)
            sock.shutdown(socket.SHUT_WR)
            return sock.recv(200)
        except OSError:
            return b""


RAW = (
    b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    b"POST /login HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\n"
    b"Content-Length: 21\r\n\r\nusername=a&password=b",
    b"POST /pki/ocsp HTTP/1.1\r\nHost: a\r\nContent-Type: application/ocsp-request\r\n"
    b"Transfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n",
    b"POST /login HTTP/1.1\r\nHost: a\r\nContent-Type: multipart/form-data; boundary=x\r\n"
    b"Content-Length: 58\r\n\r\n"
    b'--x\r\nContent-Disposition: form-data; name="a"\r\n\r\nb\r\n--x--\r\n',
)  # fmt: skip


@services
def test_raw_bytes_sent_to_gunicorn(
    app: Flask, database_url: str, redis_url: str, tmp_path: Path
) -> None:
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("AINECA_")}
    env |= {
        "AINECA_SECRET_KEY": "x" * 40,
        "AINECA_DATABASE_URL": database_url,
        "AINECA_REDIS_URL": redis_url,
        "AINECA_AUDIT_SYSLOG": "off",
        "AINECA_GUNICORN_BIND": f"127.0.0.1:{port}",
        "AINECA_GUNICORN_WORKERS": "2",
    }
    log = tmp_path / "log"
    command = [sys.executable, "-m", "gunicorn", "-c", "python:aineca.gunicorn_conf",
               "aineca:create_app()"]  # fmt: skip
    with log.open("wb") as output:
        server = subprocess.Popen(command, env=env, stdout=output, stderr=output, cwd=tmp_path)
    try:
        for _ in range(100):
            with contextlib.suppress(OSError):
                if _ask(port, RAW[0]):
                    break
            time.sleep(0.2)
        assert _ask(port, RAW[0]).startswith(b"HTTP/1.1 200")
        for rng in _rounds(1500):
            data = fuzzing.change_bytes(rng, rng.choice(RAW))
            assert b" 500 " not in _ask(port, data)[:20], data
        assert _ask(port, RAW[0]).startswith(b"HTTP/1.1 200")
    finally:
        server.send_signal(signal.SIGTERM)
        server.wait(40)
    text = log.read_text(errors="replace")
    assert "Traceback" not in text
    assert "WORKER TIMEOUT" not in text


# Faults found this way, each with the smallest input that showed it -------------------


def _name(*attributes: tuple[int, bytes]) -> bytes:
    """A request, rightly signed, whose name holds these raw values."""
    (root,) = fuzzing.read_der(fuzzing._csr(KEY, "CN=a"))
    assert root.children
    body = root.children[0]
    assert body.children
    oid = fuzzing.Node(0x06, b"\x55\x04\x03")
    values = [fuzzing.Node(0x30, children=[oid, fuzzing.Node(*one)]) for one in attributes]
    body.children[1] = fuzzing.Node(0x30, children=[fuzzing.Node(0x31, children=values)])
    signature = KEY.sign(body.encode(), ec.ECDSA(hashes.SHA384()))
    root.children[2] = fuzzing.Node(0x03, b"\0" + signature)
    return root.encode()


@pytest.mark.parametrize(
    "attributes",
    [(), ((0x0C, b"a"), (0x0C, b"a")), ((0x0C, b"\xff"),), ((0x30, b""),), ((0x03, b"\0a"),)],
    ids=["empty", "twice", "not UTF-8", "not a text", "bits"],
)
def test_names_read_too_late(attributes: tuple[tuple[int, bytes], ...]) -> None:
    """The request loads and its signature is right: only its name is broken."""
    assert x509.load_der_x509_csr(_name(*attributes)).is_signature_valid
    with pytest.raises(ProfileError) as caught:
        identity.load_csr(_name(*attributes))
    assert caught.value.problems[0].code == "csr-unreadable"


@pytest.mark.parametrize("number", [2**63, 2**100])
def test_crl_numbers_fit_the_database(number: int) -> None:
    issuer = make_ca("Root", key=KEY)
    with pytest.raises(revocation.RevocationError) as caught:
        revocation.check_crl(
            fuzzing.sample_crl(issuer.certificate, KEY, number), issuer.certificate
        )
    assert caught.value.code == "number"


def _with_serial(data: bytes, serial: bytes) -> bytes:
    """A certificate with another serial number; its signature is not checked first."""
    (root,) = fuzzing.read_der(data)
    assert root.children
    assert root.children[0].children
    root.children[0].children[1] = fuzzing.Node(0x02, serial)
    return root.encode()


def test_negative_serial_numbers() -> None:
    """They load, then fail when they are looked for in a CRL."""
    data = make_ca("Root", key=KEY).certificate.public_bytes(Encoding.DER)
    assert readx509.certificate(_with_serial(data, b"\x05")).serial_number == 5
    with pytest.raises(readx509.UnreadableError):
        readx509.certificate(_with_serial(data, b"\x80"))


def test_keys_of_an_unknown_kind() -> None:
    """A request or an issuer whose key has an algorithm that does not exist."""
    curve = b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"
    request = fuzzing._csr(KEY, "CN=a").replace(curve, curve[:-1] + b"\x7f")
    assert not readx509.is_signed(readx509.request(request))
    root = make_ca("Root", key=KEY).certificate
    data = root.public_bytes(Encoding.DER).replace(curve, curve[:-1] + b"\x7f")
    assert readx509.is_issued_by(root, root)
    assert not readx509.is_issued_by(root, readx509.certificate(data))


def test_a_passkey_cut_short() -> None:
    rp = webauthn.RelyingParty(id="pki.example.org", origin="https://pki.example.org")
    _, created, _ = fuzzing._passkey(rp)
    answer = json.loads(created)
    data = base64.urlsafe_b64decode(answer["response"]["attestationObject"] + "===")
    for size in range(0, len(data), 3):
        cut = base64.urlsafe_b64encode(data[:size]).decode().rstrip("=")
        answer["response"]["attestationObject"] = cut
        with pytest.raises(webauthn.WebAuthnError):
            webauthn.verify_registration(rp, b"challenge", json.dumps(answer))


@services
def test_numbers_with_too_many_digits(app: Flask) -> None:
    """Python refuses to read them, with an error of its own."""
    headers = api_headers(app, "carl", ("ca",))
    body = '{"name": ' + "9" * 5000 + "}"
    answer = app.test_client().post(
        "/api/v1/profiles", data=body, content_type="application/json", headers=headers
    )
    assert answer.status_code == 400


def test_imported_names_hide_nothing() -> None:
    found = make_ca("Root\u202etoor", key=KEY)
    with pytest.raises(authorities.AuthorityError) as caught:
        authorities._check_ca(found.certificate)
    assert caught.value.code == "hidden"
    with pytest.raises(mtls.CertificateError):
        mtls.parse(found.pem)


@pytest.mark.parametrize("transports", [5, None, True, "usb", [["usb"], "usb", 3]])
def test_transports_of_a_passkey(transports: Any) -> None:
    rp = webauthn.RelyingParty(id="pki.example.org", origin="https://pki.example.org")
    _, created, _ = fuzzing._passkey(rp)
    answer = json.loads(created)
    answer["response"]["transports"] = transports
    found = webauthn.verify_registration(rp, b"challenge", json.dumps(answer))
    assert found.transports == (["usb"] if isinstance(transports, list) else [])


@pytest.mark.parametrize("details", [{"a\0": 1}, {"\ud800": 1}, json.loads("[" * 60 + "]" * 60)])
def test_the_chain_refuses_keys_and_depths(details: Any) -> None:
    with pytest.raises(chain.AuditFormatError):
        chain.canonical({"details": details})


@pytest.mark.parametrize("data", [b"[" * 60_000, b'"a"', b'{"protection": []}', b"\xff"])
def test_damaged_key_stores(tmp_path: Path, data: bytes) -> None:
    directory = tmp_path / "store"
    SoftwareKeyStore.create("root", directory, None, demo=True)
    (directory / "a.key").write_bytes(data)
    (directory / "a.key").chmod(0o600)
    store = SoftwareKeyStore("root", directory, demo=True)
    assert store.peek_keys() == store.peek_public_keys() == []
    with pytest.raises(KeyStoreError), store.session(None):
        pass
    (directory / METADATA).write_bytes(data)
    with pytest.raises(KeyStoreError), store.session(None):
        pass


@pytest.mark.parametrize(
    "line",
    [
        'public_url = "https://pki.example.org:99999"',
        'public_url = "https://[::1"',
        'validation_url = "http://[pki"',
        'smtp_port = "²"',
        "smtp_port = inf",
        "smtp_port = 587.9",
        "smtp_port = true",
    ],
)
def test_settings_are_refused_at_start_up(tmp_path: Path, line: str) -> None:
    path = tmp_path / "aineca.toml"
    path.write_text(line)
    with pytest.raises(ConfigError):
        load_settings(None, {"AINECA_CONFIG": str(path)}, require_secret_key=False)


def test_settings_files_that_are_not_text(tmp_path: Path) -> None:
    path = tmp_path / "file"
    path.write_bytes(b"\xff\xfe")
    for environ in ({"AINECA_CONFIG": str(path)}, {"AINECA_SECRET_KEY_FILE": str(path)}):
        with pytest.raises(ConfigError):
            load_settings(None, environ)


@services
@pytest.mark.parametrize("host", ["..", "a..b", "a b", "a/b", "[::1", "a:99999", "é"])
def test_hosts(app: Flask, host: str) -> None:
    for path in ("/", "/none", "/api/v1/none"):
        answer = app.test_client().get(path, headers={"Host": host})
        assert answer.status_code == 400
        assert "Content-Security-Policy" in answer.headers


@services
def test_a_part_without_a_name(app: Flask) -> None:
    """Also with the CSRF check, which reads the form first."""
    app.config["WTF_CSRF_ENABLED"] = True
    body = b"--x\r\nContent-Disposition: form-data\r\n\r\nb\r\n--x--\r\n"
    kind = "multipart/form-data; boundary=x"
    assert app.test_client().post("/login", data=body, content_type=kind).status_code == 400


@services
def test_an_ocsp_request_without_a_length(app: Flask) -> None:
    body = io.BytesIO(b"\x30" * (revocation.MAX_REQUEST + 1))
    answer = app.test_client().post(
        "/pki/ocsp",
        input_stream=body,
        content_type="application/ocsp-request",
        environ_overrides={"wsgi.input_terminated": True, "CONTENT_LENGTH": ""},
    )
    assert answer.status_code == 413


def test_labels_of_keys_show(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "aineca.toml"
    config.write_text(
        f'demo_mode = true\n[keystores.root]\nbackend = "software"\ndirectory = "{tmp_path}/s"\n'
    )
    monkeypatch.setenv("AINECA_CONFIG", str(config))
    words = ["--audit-log", str(tmp_path / "log"), "generate-key", "root", "a\u200b", "ec-p384"]
    code, text = _call(signer_main.main, words)
    assert code == 1
    assert "invisible" in text


def test_workers_start_again_after_any_stop() -> None:
    """RQ ends without an error on a job it cannot read, or a slow Valkey."""
    units = Path(__file__).resolve().parents[2] / "packaging" / "debian" / "systemd"
    for name in ("aineca-worker.service", "aineca-signer@.service"):
        assert "\nRestart=always\n" in (units / name).read_text()
