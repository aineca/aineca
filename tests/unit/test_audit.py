# SPDX-License-Identifier: GPL-3.0-or-later
"""The audit chain in PostgreSQL: append, tamper detection, checkpoints, import,
syslog copy, web pages and API."""

from __future__ import annotations

import io
import itertools
import json
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from flask import Flask
from flask.testing import FlaskClient
from redis import Redis
from redis.exceptions import ConnectionError as RedisConnectionError
from rq import Queue
from sqlalchemy import create_engine, func, make_url, select, text
from sqlalchemy.exc import DBAPIError, OperationalError, ProgrammingError
from sqlalchemy.orm import Session

from aineca import audit
from aineca.audit import syslog, verification
from aineca.audit.chain import entry_hash
from aineca.db import get_engine, get_session
from aineca.jobs import SERIALIZER
from aineca.keystore import KeyAlgorithm
from aineca.keystore.software import Argon2Parameters, SoftwareKeyStore
from aineca.models.audit import AuditCheckpoint, AuditEntry, AuditVerification
from aineca.models.status import OCSPResponse
from aineca.signer import jobs, service
from aineca.signer.audit import AuditUnavailableError, DatabaseAudit, JsonLinesAudit
from tests.conftest import api_headers, make_app, role_for, sign_in
from tests.smtp import run_jobs, stop_workers

pytestmark = pytest.mark.services

FAST = Argon2Parameters(iterations=3, memory_kib=65536, lanes=1)
SECRET = b"correct horse battery staple"


def _add(app: Flask, count: int, action: str = "key.generate") -> None:
    with app.app_context():
        session = get_session()
        for number in range(count):
            audit.record(
                session,
                actor="tester",
                action=action,
                target=f"key:s/{number}",
                details={"n": number},
            )
        session.commit()


def _verify(app: Flask) -> audit.VerifyReport:
    with app.app_context():
        return audit.verify(get_session())


def _sql(app: Flask, *statements: str) -> None:
    """Run SQL as the tables' owner, triggers off: what an attacker with the
    database could do."""
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text("ALTER TABLE audit_entries DISABLE TRIGGER USER"))
        connection.execute(text("ALTER TABLE audit_checkpoints DISABLE TRIGGER USER"))
        for statement in statements:
            connection.execute(text(statement))
        connection.execute(text("ALTER TABLE audit_entries ENABLE TRIGGER USER"))
        connection.execute(text("ALTER TABLE audit_checkpoints ENABLE TRIGGER USER"))


def test_entries_are_chained(audit_app: Flask) -> None:
    _add(audit_app, 5)
    report = _verify(audit_app)
    assert report.ok
    assert report.entries == 5
    with audit_app.app_context():
        session = get_session()
        entries = audit.list_entries(session, audit.EntryFilter())
        assert [e.seq for e in entries] == [5, 4, 3, 2, 1]
        assert entries[-1].prev_hash == bytes(32)
        assert all(a.prev_hash == b.hash for a, b in itertools.pairwise(entries))
        assert audit.status(session).unsigned == 5


def test_a_rolled_back_action_leaves_no_entry(audit_app: Flask) -> None:
    with audit_app.app_context():
        session = get_session()
        audit.record(session, actor="tester", action="key.generate")
        session.rollback()
        assert audit.status(session).entries == 0


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_entries SET actor = 'someone else'",
        "DELETE FROM audit_entries",
        "TRUNCATE audit_entries CASCADE",
    ],
)
def test_the_chain_is_append_only(audit_app: Flask, statement: str) -> None:
    _add(audit_app, 2)
    with (
        audit_app.app_context(),
        pytest.raises(DBAPIError, match="append-only"),
        get_engine().begin() as connection,
    ):
        connection.execute(text(statement))
    assert _verify(audit_app).entries == 2


def test_changed_entry_is_detected(audit_app: Flask) -> None:
    _add(audit_app, 4)
    _sql(audit_app, "UPDATE audit_entries SET details = '{\"n\": 99}' WHERE seq = 2")
    report = _verify(audit_app)
    assert [(p.seq, p.message) for p in report.problems] == [
        (2, "the entry was changed after it was written")
    ]


def test_deleted_entry_is_detected(audit_app: Flask) -> None:
    _add(audit_app, 4)
    _sql(audit_app, "DELETE FROM audit_entries WHERE seq = 2")
    messages = [p.message for p in _verify(audit_app).problems]
    assert "entries 2 to 2 are missing" in messages
    assert "the entry does not follow the previous one" in messages


def test_rewritten_tail_is_detected_through_the_head(audit_app: Flask) -> None:
    _add(audit_app, 3)
    _sql(audit_app, "DELETE FROM audit_entries WHERE seq = 3")
    assert [p.message for p in _verify(audit_app).problems] == [
        "the chain's head does not match its last entry"
    ]


# Checkpoints ---------------------------------------------------------------


@pytest.fixture
def signer(audit_app: Flask, tmp_path: Path) -> Iterator[tuple[Flask, SoftwareKeyStore]]:
    """A running signer's state: the audit key's store attached, in an app context."""
    SoftwareKeyStore.create("audit", tmp_path / "audit", SECRET, kdf=FAST)
    store = SoftwareKeyStore("audit", tmp_path / "audit")
    store.open(SECRET)
    service.attach(store)
    yield audit_app, store
    service.detach()
    store.close()


def _configure(app: Flask, store: SoftwareKeyStore, algorithm: KeyAlgorithm) -> str:
    key = store.generate_key("audit", algorithm)
    app.config.update(AUDIT_KEYSTORE=store.name, AUDIT_KEY_ID=key.key_id)
    return key.key_id


@pytest.mark.parametrize("algorithm", [KeyAlgorithm.EC_P384, KeyAlgorithm.ML_DSA_87], ids=str)
def test_signer_signs_checkpoints(
    signer: tuple[Flask, SoftwareKeyStore], algorithm: KeyAlgorithm
) -> None:
    app, store = signer
    _configure(app, store, algorithm)
    _add(app, 3)
    head = _head_hash(app)
    with app.app_context():
        assert jobs.sign_audit_checkpoint() == {"seq": 3, "hash": head}
        # Its own note on the checkpoint (entry 4) is nothing new to sign.
        assert jobs.sign_audit_checkpoint() is None
    note = _last_entry(app)
    assert (note.seq, note.action, note.details["seq"]) == (4, "audit.checkpoint", 3)
    _add(app, 2)
    with app.app_context():
        assert jobs.sign_audit_checkpoint()["seq"] == 6  # type: ignore[index]
    report = _verify(app)
    assert report.ok
    assert (report.checkpoints, report.signed_up_to) == (2, 6)
    assert len(report.key_fingerprints) == 1
    with app.app_context():
        checkpoint = get_session().get(AuditCheckpoint, 1)
        assert checkpoint is not None
        assert checkpoint.algorithm == algorithm.value


def _head_hash(app: Flask) -> str:
    with app.app_context():
        return audit.list_entries(get_session(), audit.EntryFilter(), 1)[0].hash.hex()


def _rewrite(app: Flask, seq: int, actor: str) -> bytes:
    """Change one entry and recompute every hash after it, as someone who owns
    the database would: the chain still links. Returns the new head's hash."""
    with app.app_context(), Session(get_engine()) as session:
        for table in ("audit_entries", "audit_head"):
            session.execute(text(f"ALTER TABLE {table} DISABLE TRIGGER USER"))
        previous = session.get(AuditEntry, seq - 1)
        prev = previous.hash if previous else bytes(32)
        entries = session.scalars(
            select(AuditEntry).where(AuditEntry.seq >= seq).order_by(AuditEntry.seq)
        ).all()
        for entry in entries:
            if entry.seq == seq:
                entry.actor = actor
            entry.prev_hash = prev
            entry.hash = entry_hash(audit.entry_fields(entry))
            prev = entry.hash
        session.execute(
            text("UPDATE audit_head SET seq = :seq, hash = :hash"),
            {"seq": entries[-1].seq, "hash": prev},
        )
        for table in ("audit_entries", "audit_head"):
            session.execute(text(f"ALTER TABLE {table} ENABLE TRIGGER USER"))
        session.commit()
        return prev


def _last_entry(app: Flask) -> AuditEntry:
    with app.app_context():
        return audit.list_entries(get_session(), audit.EntryFilter(), 1)[0]


def test_signer_refuses_to_sign_a_changed_chain(signer: tuple[Flask, SoftwareKeyStore]) -> None:
    app, store = signer
    _configure(app, store, KeyAlgorithm.EC_P384)
    _add(app, 2)
    with app.app_context():
        jobs.sign_audit_checkpoint()
    _add(app, 2)
    _sql(app, "UPDATE audit_entries SET actor = 'forger' WHERE seq = 3")
    with app.app_context(), pytest.raises(jobs.CheckpointError, match="entry 3 was changed"):
        jobs.sign_audit_checkpoint()
    with app.app_context():
        last = audit.list_entries(get_session(), audit.EntryFilter(action="audit.checkpoint"), 1)
        assert last[0].outcome == "refused"


def test_signer_without_the_audit_key_refuses(signer: tuple[Flask, SoftwareKeyStore]) -> None:
    app, _store = signer
    app.config.update(AUDIT_KEYSTORE="elsewhere", AUDIT_KEY_ID="x")
    with app.app_context(), pytest.raises(jobs.CheckpointError, match="does not hold"):
        jobs.sign_audit_checkpoint()
    app.config.update(AUDIT_KEYSTORE="audit", AUDIT_KEY_ID="0" * 32)
    with app.app_context(), pytest.raises(jobs.CheckpointError, match="not usable"):
        jobs.sign_audit_checkpoint()


def test_rewritten_and_resigned_chain_shows_another_key(
    signer: tuple[Flask, SoftwareKeyStore],
) -> None:
    """Someone with the database and a key of their own can re-sign a rewritten
    chain: the report then lists their key's fingerprint next to the real one."""
    app, store = signer
    _configure(app, store, KeyAlgorithm.EC_P384)
    _add(app, 2)
    with app.app_context():
        jobs.sign_audit_checkpoint()
    _configure(app, store, KeyAlgorithm.EC_P384)  # another key
    _add(app, 1)
    with app.app_context():
        jobs.sign_audit_checkpoint()
    assert len(_verify(app).key_fingerprints) == 2


def test_signer_refuses_checkpoints_that_went_back(
    signer: tuple[Flask, SoftwareKeyStore], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whoever owns the database removes checkpoints and rewrites the chain;
    the signer, which wrote down its last checkpoint elsewhere, signs nothing."""
    app, store = signer
    _configure(app, store, KeyAlgorithm.EC_P384)
    monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path))
    for _ in range(2):
        _add(app, 1)
        with app.app_context():
            jobs.sign_audit_checkpoint()
    state = json.loads((tmp_path / f"audit-checkpoint-{store.name}.json").read_text())
    assert state["seq"] == 3
    _sql(app, "DELETE FROM audit_checkpoints")
    _rewrite(app, 1, "forger")
    _add(app, 1)
    with (
        app.app_context(),
        pytest.raises(jobs.CheckpointError, match="up to entry 3, is no longer the latest"),
    ):
        jobs.sign_audit_checkpoint()
    with app.app_context():
        last = audit.list_entries(get_session(), audit.EntryFilter(action="audit.checkpoint"), 1)
        assert last[0].outcome == "refused"


def test_signer_starts_from_what_it_signed(
    signer: tuple[Flask, SoftwareKeyStore], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rewritten chain, with the latest checkpoint's hash column made to match:
    its signed statement still names the old hash."""
    app, store = signer
    _configure(app, store, KeyAlgorithm.EC_P384)
    monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path))
    _add(app, 2)
    with app.app_context():
        jobs.sign_audit_checkpoint()
    _rewrite(app, 1, "forger")
    with app.app_context(), get_engine().begin() as connection:
        new = connection.scalar(text("SELECT hash FROM audit_entries WHERE seq = 2"))
        connection.execute(text("ALTER TABLE audit_checkpoints DISABLE TRIGGER USER"))
        connection.execute(text("UPDATE audit_checkpoints SET entry_hash = :h"), {"h": new})
        connection.execute(text("ALTER TABLE audit_checkpoints ENABLE TRIGGER USER"))
    _add(app, 1)
    with (
        app.app_context(),
        pytest.raises(jobs.CheckpointError, match="checkpoint 2 does not match what was signed"),
    ):
        jobs.sign_audit_checkpoint()


def test_nothing_waits_after_a_checkpoint(
    signer: tuple[Flask, SoftwareKeyStore], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The signer's note is not an entry to sign: the timer has nothing to do."""
    app, store = signer
    _configure(app, store, KeyAlgorithm.EC_P384)
    monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path))
    _add(app, 2)
    with app.app_context():
        jobs.sign_audit_checkpoint()
        assert audit.status(get_session()).unsigned == 0
    # A note written by someone else is an entry like any other.
    _add(app, 1, action="audit.checkpoint")
    with app.app_context():
        assert audit.status(get_session()).unsigned == 1


def test_signer_goes_on_after_stopping_before_writing_down(
    signer: tuple[Flask, SoftwareKeyStore], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stopped after the commit, before its note: the next checkpoint is its own."""
    app, store = signer
    _configure(app, store, KeyAlgorithm.EC_P384)
    monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path))
    state_file = tmp_path / f"audit-checkpoint-{store.name}.json"
    _add(app, 1)
    with app.app_context():
        jobs.sign_audit_checkpoint()
    first = state_file.read_bytes()
    _add(app, 1)
    with app.app_context():
        jobs.sign_audit_checkpoint()
    state_file.write_bytes(first)
    _add(app, 1)
    with app.app_context():
        assert jobs.sign_audit_checkpoint() is not None
    state_file.write_text("{}")
    _add(app, 1)
    with app.app_context(), pytest.raises(jobs.CheckpointError, match="cannot be read"):
        jobs.sign_audit_checkpoint()


def test_forged_or_removed_checkpoints_are_detected(signer: tuple[Flask, SoftwareKeyStore]) -> None:
    app, store = signer
    _configure(app, store, KeyAlgorithm.EC_P384)
    # Each round adds an entry, signs it, and the signer's note follows: the
    # checkpoints cover entries 1, 3 and 5.
    for _ in range(3):
        _add(app, 1)
        with app.app_context():
            jobs.sign_audit_checkpoint()
    _sql(app, "UPDATE audit_checkpoints SET signature = signature || '\\x00'::bytea WHERE seq = 3")
    problems = _verify(app).problems
    assert [(p.kind, p.seq, p.message) for p in problems] == [
        ("checkpoint", 3, "the checkpoint's signature is not valid")
    ]
    assert _verify(app).signed_up_to == 5
    _sql(app, "DELETE FROM audit_checkpoints WHERE seq = 3")
    problems = _verify(app).problems
    assert [(p.seq, p.message) for p in problems] == [
        (5, "the checkpoint does not follow the previous one")
    ]


# Import ----------------------------------------------------------------------


def _offline_log(tmp_path: Path, count: int) -> bytes:
    log = JsonLinesAudit(tmp_path / "key-events.jsonl", "max via aineca-signer")
    for number in range(count):
        log.write("key.generate", target=f"key:root/{number}", details={"label": f"root {number}"})
    return (tmp_path / "key-events.jsonl").read_bytes()


def test_import_is_idempotent(audit_app: Flask, tmp_path: Path) -> None:
    data = _offline_log(tmp_path, 2)
    with audit_app.app_context():
        session = get_session()
        first = audit.import_key_event_log(session, data, actor="auditor", name="k.jsonl")
        session.commit()
        assert (first.added, first.already) == (2, 0)
    JsonLinesAudit(tmp_path / "key-events.jsonl", "max").write("ca.create-root", target="ca:CN=R")
    data = (tmp_path / "key-events.jsonl").read_bytes()
    with audit_app.app_context():
        session = get_session()
        again = audit.import_key_event_log(session, data, actor="auditor", name="k.jsonl")
        session.commit()
        assert (again.lines, again.added, again.already) == (3, 1, 2)
        imported = audit.list_entries(session, audit.EntryFilter(actor="max"))
        assert [e.target for e in imported] == ["ca:CN=R", "key:root/1", "key:root/0"]
        assert imported[0].details["imported"]["by"] == "auditor"
        assert imported[0].details["original"]["action"] == "ca.create-root"
    assert _verify(audit_app).ok


# Syslog copy -------------------------------------------------------------------


@pytest.fixture
def syslog_socket(tmp_path: Path) -> Iterator[socket.socket]:
    path = tmp_path / "syslog.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
        server.bind(str(path))
        server.settimeout(0.5)
        syslog._copier.target = syslog.parse_target(f"unix:{path}", "authpriv", "aineca@32473")
        yield server
    syslog.disable()


def test_committed_entries_are_copied_to_syslog(
    audit_app: Flask, syslog_socket: socket.socket
) -> None:
    _add(audit_app, 1)
    message = syslog_socket.recv(65536).decode()
    assert " aineca-audit " in message
    assert '[aineca@32473 seq="1" action="key.generate"' in message
    with audit_app.app_context():
        session = get_session()
        audit.record(session, actor="tester", action="key.destroy")
        session.rollback()
    with pytest.raises(TimeoutError):
        syslog_socket.recv(65536)


def test_syslog_outage_never_blocks_and_is_recorded(audit_app: Flask, tmp_path: Path) -> None:
    syslog._copier.target = syslog.parse_target(f"unix:{tmp_path / 'none.sock'}", "authpriv", "a@1")
    try:
        _add(audit_app, 2)
        with audit_app.app_context():
            actions = [e.action for e in audit.list_entries(get_session(), audit.EntryFilter())]
        # Newest first: the outage is recorded once, after the first lost copy.
        assert actions == ["audit.syslog.failed", "key.generate", "key.generate"]
        path = tmp_path / "back.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
            server.bind(str(path))
            syslog._copier.target = syslog.parse_target(f"unix:{path}", "authpriv", "a@1")
            _add(audit_app, 1)
        with audit_app.app_context():
            last = audit.list_entries(get_session(), audit.EntryFilter(), 1)[0]
        assert (last.action, last.details) == ("audit.syslog.restored", {"lost": 3})
    finally:
        syslog.disable()


def test_a_frozen_receiver_never_holds_aineca_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A local receiver that stops reading costs no wait, and no busy loop."""
    monkeypatch.setattr(syslog, "_TIMEOUT", 0.5)
    recorded: list[tuple[str, str, dict[str, object]]] = []
    path = tmp_path / "frozen.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
        server.bind(str(path))  # and never reads
        syslog._copier.target = syslog.parse_target(f"unix:{path}", "authpriv", "a@1")
        entry = {
            "time": "2026-12-17T00:00:00.000000Z",
            "actor": "tester",
            "action": "key.generate",
            "outcome": "done",
            "target": "key:s/0",
            "details": {},
            "prev": "00" * 32,
            "hash": "11" * 32,
        }
        entries = [{**entry, "seq": n} for n in range(1, 5001)]
        sender = threading.Thread(
            target=syslog._copier.deliver,
            args=(entries, lambda *call: recorded.append(call)),
            daemon=True,
        )
        try:
            started, busy = time.monotonic(), time.process_time()
            sender.start()
            sender.join(10)
            assert not sender.is_alive(), "the copy blocks its caller"
            assert time.monotonic() - started < syslog._TIMEOUT
            assert time.process_time() - busy < syslog._TIMEOUT
            assert [call[0] for call in recorded] == ["audit.syslog.failed"]
            # What the receiver took is sent; the rest of the batch is counted lost.
            assert 0 < syslog._copier.lost < len(entries)
        finally:
            syslog.disable()


def _entries(count: int) -> list[dict[str, object]]:
    entry = {"time": "2026-12-17T00:00:00.000000Z", "actor": "t", "action": "key.generate"}
    return [{**entry, "seq": n} for n in range(1, count + 1)]


def test_a_receiver_that_keeps_aineca_waiting_is_left_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """After one wait, copies are given up for a while, and counted lost."""
    calls: list[object] = []

    def slow(entry: object, target: object) -> None:
        calls.append(entry)
        raise TimeoutError

    monkeypatch.setattr(syslog, "send", slow)
    syslog._copier.target = syslog.parse_target("tcp:192.0.2.1:6514", "authpriv", "a@1")
    try:
        syslog._copier.deliver(_entries(3), lambda *call: None)
        syslog._copier.deliver(_entries(2), lambda *call: None)
        assert (len(calls), syslog._copier.lost) == (1, 5)
        syslog._copier.paused_until = 0.0
        syslog._copier.deliver(_entries(1), lambda *call: None)
        assert len(calls) == 2
    finally:
        syslog.disable()


def test_one_copy_that_fails_loses_only_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    """A message the receiver refuses (too long, say) is not a frozen receiver."""
    sent: list[object] = []

    def picky(entry: dict[str, object], target: object) -> None:
        if entry["seq"] == 2:
            raise OSError(90, "Message too long")
        sent.append(entry["seq"])

    monkeypatch.setattr(syslog, "send", picky)
    syslog._copier.target = syslog.parse_target("udp:192.0.2.1:514", "authpriv", "a@1")
    recorded: list[tuple[object, ...]] = []
    try:
        syslog._copier.deliver(_entries(3), lambda *call: recorded.append(call))
        assert sent == [1, 3]
        assert [(c[0], c[2].get("lost")) for c in recorded] == [  # type: ignore[attr-defined]
            ("audit.syslog.failed", None),
            ("audit.syslog.restored", 1),
        ]
    finally:
        syslog.disable()


def test_verify_sees_one_moment(audit_app: Flask, monkeypatch: pytest.MonkeyPatch) -> None:
    """Entries written while the chain is read are not reported as tampering."""
    _add(audit_app, 3)
    entries = audit._entries

    def busy(session: Session) -> Iterator[object]:
        yield from entries(session)
        _add(audit_app, 1)  # written meanwhile, in another transaction

    monkeypatch.setattr(audit, "_entries", busy)
    report = _verify(audit_app)
    assert report.problems == []
    assert report.entries == 3
    monkeypatch.undo()
    assert _verify(audit_app).entries == 4


# Web pages -------------------------------------------------------------------


def _signed_in(app: Flask) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client)
    return client


def test_pages(audit_app: Flask) -> None:
    _add(audit_app, 3)
    _add(audit_app, 1, action="ca.create-root")
    client = _signed_in(audit_app)
    html = client.get("/admin/audit/").get_data(as_text=True)
    assert "<h1>Audit log</h1>" in html
    assert html.count('href="/admin/audit/entries/') == 4
    html = client.get("/admin/audit/?action=ca.&lang=fr").get_data(as_text=True)
    assert html.count('href="/admin/audit/entries/') == 1
    assert "<h1>Journal d'audit</h1>" in html
    html = client.get("/admin/audit/entries/2?lang=en").get_data(as_text=True)
    assert "key:s/1" in html
    assert "not signed yet" in html
    assert 'href="/admin/audit/entries/3"' in html
    html = client.get("/admin/audit/entries/4?lang=en").get_data(as_text=True)
    assert 'href="/admin/audit/entries/3"' in html
    assert 'href="/admin/audit/entries/5"' not in html  # the last one: no next entry
    assert client.get("/admin/audit/entries/99").status_code == 404
    assert "No checkpoint yet." in client.get("/admin/audit/checkpoints").get_data(as_text=True)


def test_paging(audit_app: Flask) -> None:
    _add(audit_app, 55)
    client = _signed_in(audit_app)
    html = client.get("/admin/audit/").get_data(as_text=True)
    assert html.count('href="/admin/audit/entries/') == 50
    assert 'href="/admin/audit/?before=6"' in html
    html = client.get("/admin/audit/?before=6").get_data(as_text=True)
    assert html.count('href="/admin/audit/entries/') == 5


def test_verify_from_the_page(audit_app: Flask, monkeypatch: pytest.MonkeyPatch) -> None:
    audit_app.config["WTF_CSRF_ENABLED"] = False
    _add(audit_app, 2)
    client = _signed_in(audit_app)
    real = audit.verify

    def not_here(_session: Session) -> audit.VerifyReport:
        raise AssertionError("the page verified the chain itself")

    # The page asks; the job worker reads the chain.
    monkeypatch.setattr(audit, "verify", not_here)
    fragment = client.post("/admin/audit/verify", headers={"HX-Request": "true"}).get_data(
        as_text=True
    )
    assert "it waits for the job worker" in fragment
    assert 'hx-get="/admin/audit/verifications/1?seen=' in fragment
    assert "<html" not in fragment
    monkeypatch.setattr(audit, "verify", real)
    run_jobs(audit_app)
    fragment = client.get("/admin/audit/verifications/1", headers={"HX-Request": "true"}).get_data(
        as_text=True
    )
    assert "The audit chain verifies" in fragment
    assert "hx-get" not in fragment
    _sql(audit_app, "UPDATE audit_entries SET actor = 'x' WHERE seq = 1")
    response = client.post("/admin/audit/verify")
    assert response.status_code == 303
    assert response.location == "/admin/audit/verifications/2"
    run_jobs(audit_app)
    page = client.get("/admin/audit/verifications/2").get_data(as_text=True)
    assert "The audit chain does not verify" in page
    assert "Entry 1:" in page
    assert client.get("/admin/audit/verifications/3").status_code == 404
    with audit_app.app_context():
        verifications = audit.list_entries(get_session(), audit.EntryFilter(action="audit.verify"))
    assert [e.outcome for e in verifications] == ["failed", "done"]
    assert verifications[0].details["verification"] == 2


def test_one_verification_at_a_time(audit_app: Flask, redis_url: str) -> None:
    audit_app.config["WTF_CSRF_ENABLED"] = False
    client = _signed_in(audit_app)
    first = client.post("/admin/audit/verify")
    assert client.post("/admin/audit/verify").location == first.location
    # Its job lost, as when Valkey loses its data: it stopped, and another may run.
    Queue(connection=Redis.from_url(redis_url), serializer=SERIALIZER).empty()
    with audit_app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text("UPDATE audit_verifications SET requested_at = :when"),
            {"when": audit.now() - verification.QUEUED_WITHIN * 2},
        )
    second = client.post("/admin/audit/verify")
    assert second.location != first.location
    page = client.get(first.location).get_data(as_text=True)
    assert "stopped before its end" in page
    stop_workers(audit_app)
    page = client.get(second.location).get_data(as_text=True)
    assert '<div id="audit-verification"' in page
    assert "The job worker is not running" in page
    assert "Refresh" in page
    # Polling: nothing new is sent while nothing changed.
    polled = {"HX-Request": "true", "HX-Target": "audit-verification"}
    seen = f"{second.location}?seen=waiting-stopped"
    assert client.get(seen, headers=polled).status_code == 204
    assert client.get(f"{second.location}?seen=waiting-running", headers=polled).status_code == 200
    run_jobs(audit_app)
    page = client.get(second.location).get_data(as_text=True)
    assert '<section class="report report--ok"' in page
    assert client.get(seen, headers=polled).status_code == 200


def _verification_row(app: Flask, **values: object) -> int:
    with app.app_context():
        session = get_session()
        row = AuditVerification(requested_by="ana", **values)
        session.add(row)
        session.commit()
        return row.id


def _set_verification(app: Flask, number: int, outcome: str) -> None:
    """End a verification from another connection, as another process would."""
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text(
                "UPDATE audit_verifications SET outcome = :outcome, finished_at = now() "
                "WHERE id = :number"
            ),
            {"outcome": outcome, "number": number},
        )


def test_a_lost_verification_shows_as_stopped(audit_app: Flask) -> None:
    client = audit_app.test_client()
    client.environ_base["HTTP_AUTHORIZATION"] = api_headers(audit_app)["Authorization"]
    long_ago = audit.now() - verification.QUEUED_WITHIN * 2
    # Just written, its job not queued yet: it waits.
    fresh = _verification_row(audit_app)
    assert client.get(f"/api/v1/audit/verifications/{fresh}").get_json()["state"] == "waiting"
    _set_verification(audit_app, fresh, "stopped")
    # Its job lost long after: it stopped, seen from the page or the API.
    lost = _verification_row(audit_app, requested_at=long_ago)
    assert client.get(f"/api/v1/audit/verifications/{lost}").get_json()["state"] == "stopped"
    # Running past the limit: stopped too.
    late = _verification_row(
        audit_app, requested_at=long_ago, started_at=audit.now() - verification.RUN_LIMIT * 2
    )
    assert client.get(f"/api/v1/audit/verifications/{late}").get_json()["state"] == "stopped"


def test_the_job_runs_a_verification_once(
    audit_app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    _add(audit_app, 1)
    with audit_app.app_context():
        session = get_session()
        old = AuditVerification(
            requested_by="ana",
            requested_at=audit.now() - verification.KEPT * 2,
            finished_at=audit.now() - verification.KEPT * 2,
            outcome="ok",
        )
        session.add(old)
        session.commit()
        first = verification.request(session, actor="ana").id
        verification.run(first)
        verification.run(first)  # sent twice: nothing more
        assert session.get(AuditVerification, old.id) is None  # kept 30 days
        # It fails: stopped, and another may be asked for.
        second = verification.request(session, actor="ana").id

        def broken(_session: Session) -> audit.VerifyReport:
            raise RuntimeError("database gone")

        monkeypatch.setattr(audit, "verify", broken)
        with pytest.raises(RuntimeError):
            verification.run(second)
        session.expire_all()
        assert session.get(AuditVerification, second).outcome == "stopped"
        verifications = audit.list_entries(session, audit.EntryFilter(action="audit.verify"))
    assert [e.details["verification"] for e in verifications] == [first]


def test_a_verification_stopped_meanwhile_stays_stopped(
    audit_app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = audit.verify
    with audit_app.app_context():
        session = get_session()
        number = verification.request(session, actor="ana").id

        def slow(reading: Session) -> audit.VerifyReport:
            # Meanwhile its job is counted as lost, and it is stopped.
            _set_verification(audit_app, number, "stopped")
            return real(reading)

        monkeypatch.setattr(audit, "verify", slow)
        verification.run(number)
        session.expire_all()
        assert session.get(AuditVerification, number).outcome == "stopped"
        assert not audit.list_entries(session, audit.EntryFilter(action="audit.verify"))


def test_only_the_first_problems_are_kept(
    audit_app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_app.config["WTF_CSRF_ENABLED"] = False
    _add(audit_app, 3)
    _sql(audit_app, "UPDATE audit_entries SET actor = 'x'")
    monkeypatch.setattr(verification, "PROBLEMS_KEPT", 1)
    client = _signed_in(audit_app)
    location = client.post("/admin/audit/verify").location
    run_jobs(audit_app)
    page = client.get(location).get_data(as_text=True)
    assert "The first 1 of 3 problems:" in page
    assert page.count("<li>Entry ") == 1


def test_a_verification_needs_the_queue(audit_app: Flask, monkeypatch: pytest.MonkeyPatch) -> None:
    audit_app.config["WTF_CSRF_ENABLED"] = False
    client = _signed_in(audit_app)

    def out_of_reach() -> Queue:
        raise RedisConnectionError("out of reach")

    monkeypatch.setattr(verification, "get_queue", out_of_reach)
    fragment = client.post("/admin/audit/verify", headers={"HX-Request": "true"})
    assert "out of reach" in fragment.get_data(as_text=True)
    assert client.post("/admin/audit/verify").status_code == 503
    api = client.post(
        "/api/v1/audit/verifications",
        headers=api_headers(audit_app),
        content_type="application/json",
    )
    assert api.status_code == 503
    with audit_app.app_context():
        assert get_session().scalar(select(func.count(AuditVerification.id))) == 0


def test_checkpoint_request(audit_app: Flask, redis_url: str) -> None:
    audit_app.config["WTF_CSRF_ENABLED"] = False
    client = _signed_in(audit_app)
    html = client.post("/admin/audit/checkpoint", headers={"HX-Request": "true"}).get_data(
        as_text=True
    )
    assert "No audit key is configured" in html
    audit_app.config.update(AUDIT_KEYSTORE="audit", AUDIT_KEY_ID="ab")
    html = client.post("/admin/audit/checkpoint", headers={"HX-Request": "true"}).get_data(
        as_text=True
    )
    assert "Checkpoint requested" in html
    queue = Queue("signer:audit", connection=Redis.from_url(redis_url), serializer=SERIALIZER)
    assert [job.func_name for job in queue.get_jobs()] == [
        "aineca.signer.jobs.sign_audit_checkpoint"
    ]
    assert client.post("/admin/audit/checkpoint").status_code == 303


def test_import_from_the_page(audit_app: Flask, tmp_path: Path) -> None:
    audit_app.config["WTF_CSRF_ENABLED"] = False
    client = _signed_in(audit_app)
    data = _offline_log(tmp_path, 2)
    response = client.post(
        "/admin/audit/import", data={"log": (io.BytesIO(data), "key-events.jsonl")}
    )
    assert response.status_code == 200
    assert "Log imported" in response.get_data(as_text=True)
    tampered = data.replace(b"root 1", b"root X")
    response = client.post(
        "/admin/audit/import", data={"log": (io.BytesIO(tampered), "key-events.jsonl")}
    )
    assert response.status_code == 422
    assert "Log refused" in response.get_data(as_text=True)
    assert client.post("/admin/audit/import", data={}).status_code == 400
    with audit_app.app_context():
        imports = audit.list_entries(get_session(), audit.EntryFilter(action="audit.import"))
    assert [e.outcome for e in imports] == ["refused", "done"]


# API ----------------------------------------------------------------------------


def test_api(audit_app: Flask, tmp_path: Path) -> None:
    _add(audit_app, 3)
    client = audit_app.test_client()
    client.environ_base["HTTP_AUTHORIZATION"] = api_headers(audit_app)["Authorization"]
    entries = client.get("/api/v1/audit/entries?limit=2").get_json()
    assert [e["seq"] for e in entries] == [3, 2]
    assert len(entries[0]["hash"]) == 64
    assert client.get("/api/v1/audit/entries?before=2").get_json()[0]["seq"] == 1
    assert client.get("/api/v1/audit/entries?outcome=bogus").status_code == 422
    assert client.get("/api/v1/audit/entries/2").get_json()["target"] == "key:s/1"
    assert client.get("/api/v1/audit/entries/9").status_code == 404
    assert client.get("/api/v1/audit/status").get_json() == {
        "entries": 3,
        "unsigned": 3,
        "last_checkpoint": None,
    }
    asked = client.post("/api/v1/audit/verifications", content_type="application/json")
    assert asked.status_code == 202
    assert asked.headers["Location"] == "/api/v1/audit/verifications/1"
    assert asked.get_json()["state"] == "waiting"
    assert asked.get_json()["ok"] is None
    run_jobs(audit_app)
    report = client.get("/api/v1/audit/verifications/1").get_json()
    assert report["state"] == "done"
    assert report["ok"] is True
    assert report["entries"] == 3
    assert report["problems"] == []
    assert client.get("/api/v1/audit/verifications/2").status_code == 404
    assert (
        client.post("/api/v1/audit/checkpoints", content_type="application/json").status_code == 409
    )
    response = client.post(
        "/api/v1/audit/imports",
        data={"log": (io.BytesIO(_offline_log(tmp_path, 1)), "k.jsonl")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 201
    assert response.get_json()["added"] == 1
    response = client.post(
        "/api/v1/audit/imports",
        data={"log": (io.BytesIO(b"{bad\n"), "k.jsonl")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 422


# Command line -------------------------------------------------------------------


def test_cli(audit_app: Flask) -> None:
    _add(audit_app, 2)
    runner = audit_app.test_cli_runner()
    assert "entries: 2" in runner.invoke(args=["audit", "status"]).output
    result = runner.invoke(args=["audit", "verify"])
    assert result.exit_code == 0
    assert "the audit chain verifies" in result.output
    result = runner.invoke(args=["audit", "checkpoint"])
    assert result.exit_code == 1
    assert "audit_keystore" in result.output
    _sql(audit_app, "UPDATE audit_entries SET actor = 'x' WHERE seq = 1")
    assert runner.invoke(args=["audit", "verify"]).exit_code == 1


@pytest.fixture
def signer_role(audit_app: Flask, database_url: str) -> Iterator[str]:
    """A role that has more rights than the signer needs."""
    role = role_for(database_url, "aineca-signer-test")

    def drop() -> None:
        with audit_app.app_context(), get_engine().begin() as connection:
            found = text("SELECT 1 FROM pg_roles WHERE rolname = :role")
            if connection.execute(found, {"role": role}).scalar():
                connection.execute(text(f'DROP OWNED BY "{role}"'))
                connection.execute(text(f'DROP ROLE "{role}"'))

    drop()
    with audit_app.app_context(), get_engine().begin() as connection:
        connection.execute(text(f'CREATE ROLE "{role}" LOGIN'))
        connection.execute(text(f'GRANT ALL ON ALL TABLES IN SCHEMA public TO "{role}"'))
    yield role
    drop()


def test_grant_signer_gives_the_strict_minimum(audit_app: Flask, signer_role: str) -> None:
    runner = audit_app.test_cli_runner()
    result = runner.invoke(args=["db", "grant-signer", signer_role])
    assert result.exit_code == 0, result.output
    with audit_app.app_context(), Session(get_engine()) as session:
        tables = session.execute(
            text(
                "SELECT c.relname, p FROM pg_class c, unnest(ARRAY['SELECT','INSERT','UPDATE',"
                "'DELETE','TRUNCATE','REFERENCES','TRIGGER']) p WHERE c.relkind = 'r' "
                "AND c.relnamespace = 'public'::regnamespace "
                "AND has_table_privilege(:role, c.oid, p)"
            ),
            {"role": signer_role},
        ).all()
        columns = session.execute(
            text(
                "SELECT table_name, column_name FROM information_schema.column_privileges "
                "WHERE grantee = :role AND privilege_type = 'UPDATE'"
            ),
            {"role": signer_role},
        ).all()
        read = session.execute(
            text(
                "SELECT column_name FROM information_schema.column_privileges "
                "WHERE grantee = :role AND privilege_type = 'SELECT' AND table_name = 'users'"
            ),
            {"role": signer_role},
        ).all()
    assert {tuple(row) for row in tables} == {
        ("audit_entries", "SELECT"),
        ("audit_entries", "INSERT"),
        ("audit_checkpoints", "SELECT"),
        ("audit_checkpoints", "INSERT"),
        ("audit_head", "SELECT"),
        # The schema's version, which it checks as it starts.
        ("alembic_version", "SELECT"),
        ("certificate_authorities", "SELECT"),
        ("profiles", "SELECT"),
        ("profile_versions", "SELECT"),
        ("certificate_requests", "SELECT"),
        ("certificates", "SELECT"),
        ("certificates", "INSERT"),
        ("request_approvals", "SELECT"),
        ("request_officers", "SELECT"),
        ("signer_keys", "SELECT"),
        ("signer_keys", "INSERT"),
        ("signer_keys", "DELETE"),
        ("crls", "SELECT"),
        ("earlier_ca_certificates", "SELECT"),
        ("user_roles", "SELECT"),
        ("account_openings", "SELECT"),
        ("compromised_keys", "SELECT"),
        ("crls", "INSERT"),
        ("crls", "DELETE"),
        ("ocsp_responders", "SELECT"),
        ("ocsp_responders", "INSERT"),
        ("ocsp_responses", "SELECT"),
        ("ocsp_responses", "INSERT"),
        ("ocsp_responses", "UPDATE"),
        ("ocsp_responses", "DELETE"),
        ("settings", "SELECT"),
    }
    # It never moves the head of the chain itself: it locks it through
    # the owner's function, and the owner's trigger moves it.
    assert {tuple(row) for row in columns} == {
        ("certificate_requests", "status"),
        ("certificate_requests", "failure"),
        *(("ocsp_responses", column.name) for column in OCSPResponse.__table__.columns),
    }
    # Of the accounts, whether they are active, and nothing else.
    assert {row[0] for row in read} == {"id", "active"}
    with audit_app.app_context(), Session(get_engine()) as session:
        lock = text("SELECT has_function_privilege(:role, 'aineca_audit_lock_head()', 'EXECUTE')")
        assert session.execute(lock, {"role": signer_role}).scalar_one() is True
    assert runner.invoke(args=["db", "grant-signer", "x; DROP"]).exit_code != 0


def test_these_rights_are_enough_for_the_signer(
    signer: tuple[Flask, SoftwareKeyStore], signer_role: str, database_url: str
) -> None:
    app, store = signer
    _configure(app, store, KeyAlgorithm.EC_P384)
    assert app.test_cli_runner().invoke(args=["db", "grant-signer", signer_role]).exit_code == 0
    url = make_url(database_url).update_query_dict({"options": f"-c role={signer_role}"})
    as_signer = make_app(
        DATABASE_URL=url.render_as_string(hide_password=False),
        AUDIT_KEYSTORE=app.config["AUDIT_KEYSTORE"],
        AUDIT_KEY_ID=app.config["AUDIT_KEY_ID"],
    )
    with as_signer.app_context():
        DatabaseAudit(get_engine(), "aineca-signer").write("signer.start")
        head = _head_hash(app)
        assert jobs.sign_audit_checkpoint() == {"seq": 1, "hash": head}
        for statement in ("SELECT * FROM users", "DELETE FROM audit_entries"):
            with (
                pytest.raises(ProgrammingError, match="permission denied"),
                get_engine().begin() as connection,
            ):
                connection.execute(text(statement))
    assert _verify(app).ok


def test_db_upgrade_renews_the_signer_rights(audit_app: Flask, signer_role: str) -> None:
    web = make_url(audit_app.config["DATABASE_URL"])
    audit_app.config["SIGNER_DATABASE_URL"] = web.set(username=signer_role).render_as_string(
        hide_password=False
    )
    runner = audit_app.test_cli_runner()
    assert runner.invoke(args=["db", "upgrade"]).exit_code == 0
    with audit_app.app_context(), Session(get_engine()) as session:
        for table in ("users", "audit_personal_values", "api_token_names"):
            rights = "SELECT, INSERT, UPDATE, DELETE, TRUNCATE"
            query = text(f"SELECT has_table_privilege(:role, :table, '{rights}')")
            granted = session.execute(query, {"role": signer_role, "table": table})
            assert granted.scalar_one() is False
    audit_app.config["SIGNER_DATABASE_URL"] = "postgresql+psycopg://no-such-role@/aineca"
    result = runner.invoke(args=["db", "upgrade"])
    assert result.exit_code == 0
    assert "createuser no-such-role" in result.output


def test_upgrading_the_package_before_the_database(audit_app: Flask, signer_role: str) -> None:
    """The package gives the signer its rights while the schema is still the old one."""
    with audit_app.app_context(), get_engine().begin() as connection:
        connection.execute(text("DROP SCHEMA public CASCADE"))
        connection.execute(text("CREATE SCHEMA public"))
    runner = audit_app.test_cli_runner()
    query = text("SELECT has_table_privilege(:role, :table, 'INSERT')")
    for revision, table in (
        ("0004", "audit_entries"),
        ("0005", "certificates"),
        ("head", "certificates"),
    ):
        assert runner.invoke(args=["db", "upgrade", revision]).exit_code == 0
        result = runner.invoke(args=["db", "grant-signer", signer_role])
        assert result.exit_code == 0, result.output
        with audit_app.app_context(), Session(get_engine()) as session:
            assert session.execute(query, {"role": signer_role, "table": table}).scalar_one()


def test_refused_peer_authentication_is_explained(monkeypatch: pytest.MonkeyPatch) -> None:
    class RefusingSession:
        def __init__(self, _engine: object) -> None:
            cause = Exception('FATAL:  Peer authentication failed for user "aineca-signer"')
            raise OperationalError("connect", {}, cause)

    monkeypatch.setattr("aineca.signer.audit.Session", RefusingSession)
    engine = create_engine("postgresql+psycopg://aineca-signer@/aineca")
    with pytest.raises(AuditUnavailableError, match=r"as the role aineca-signer: .*pg_ident\.conf"):
        DatabaseAudit(engine, "tester").write("key.generate")


def test_signer_ceremony_writes_to_the_chain(
    audit_app: Flask,
    tmp_path: Path,
    database_url: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from aineca.signer import main as signer_main

    (tmp_path / "secret").write_bytes(SECRET)
    config = tmp_path / "aineca.toml"
    config.write_text(
        f'database_url = "{database_url}"\naudit_syslog = "off"\n\n'
        f'[keystores.ca]\nbackend = "software"\ndirectory = "{tmp_path}/ca"\n'
        f'secret_file = "{tmp_path}/secret"\n'
    )
    monkeypatch.setenv("AINECA_CONFIG", str(config))
    monkeypatch.setattr(SoftwareKeyStore, "create", classmethod(_fast_create))
    assert signer_main.main(["init-store", "ca"]) == 0
    assert signer_main.main(["generate-key", "ca", "root", "ec-p384"]) == 0
    with audit_app.app_context():
        entries = audit.list_entries(get_session(), audit.EntryFilter())
    assert [(e.action, e.outcome) for e in entries] == [
        ("key.generate", "done"),
        ("key.generate", "requested"),
        ("keystore.create", "done"),
        ("keystore.create", "requested"),
    ]
    assert entries[1].details == {"label": "root", "algorithm": "ec-p384"}
    assert entries[0].target.startswith("key:ca/")
    assert entries[0].details["label"] == "root"
    assert _verify(audit_app).ok

    # No trace, no key: the request is recorded before anything is done.
    unreachable = "postgresql+psycopg://aineca@localhost:1/aineca"
    original = config.read_text()
    config.write_text(original.replace(database_url, unreachable))
    capsys.readouterr()
    assert signer_main.main(["generate-key", "ca", "lost", "ec-p384"]) == 1
    error = capsys.readouterr().err
    assert "nothing was done, because the audit log cannot be written: " in error
    assert "Traceback" not in error
    assert len(list((tmp_path / "ca").glob("*.key"))) == 1

    config.write_text(original.replace(f'database_url = "{database_url}"\n', ""))
    assert signer_main.main(["list-keys", "ca"]) == 1  # no database, no --audit-log


_ORIGINAL_CREATE = SoftwareKeyStore.create.__func__  # type: ignore[attr-defined]


def _fast_create(cls: type[SoftwareKeyStore], *args: object, **kwargs: object) -> object:
    kwargs.setdefault("kdf", FAST)
    return _ORIGINAL_CREATE(cls, *args, **kwargs)
