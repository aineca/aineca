# SPDX-License-Identifier: GPL-3.0-or-later
"""What the audit log records: offline lines kept apart, and requests before they are acted on."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path

import pytest
from flask import Flask
from rq.job import JobStatus
from sqlalchemy import select
from sqlalchemy.orm import Session

from aineca import audit, registration, revocation
from aineca.audit import checkpoint
from aineca.db import get_engine, get_session
from aineca.jobs import get_queue
from aineca.models.audit import AuditEntry
from aineca.models.pki import CertificateAuthority
from aineca.signer import service
from aineca.signer.audit import JsonLinesAudit
from tests.conftest import api_headers, sign_in
from tests.registration import (
    SignerStore,
    add_profile,
    allow,
    approve,
    file_request,
    install,
    make_csr,
    rule,
    signer_store,
)

pytestmark = pytest.mark.services


def _chained(tmp_path: Path, action: str, actor: str = "alice") -> bytes:
    log = JsonLinesAudit(tmp_path / "k.jsonl", actor)
    log.write(action, target="request:1")
    return (tmp_path / "k.jsonl").read_bytes()


def _import(app: Flask, data: bytes) -> list[audit.AuditEntry]:
    with app.app_context():
        session = get_session()
        try:
            audit.import_key_event_log(session, data, actor="carl", name="k.jsonl")
        except audit.LogImportError:
            session.rollback()
            return []
        session.commit()
        return [e for e in audit.list_entries(session, audit.EntryFilter()) if e.imported_from]


def test_an_imported_line_never_passes_for_an_entry_of_aineca(
    audit_app: Flask, tmp_path: Path
) -> None:
    assert _import(audit_app, _chained(tmp_path, "request.approve")) == []
    (tmp_path / "second").mkdir()
    found = _import(audit_app, _chained(tmp_path / "second", "key.generate"))
    assert [(e.action, e.actor) for e in found] == [("offline.key.generate", "offline.alice")]


def test_unchained_lines_are_refused_unless_a_chained_line_covers_them(
    audit_app: Flask, tmp_path: Path
) -> None:
    line = json.dumps({"action": "key.generate", "actor": "max", "target": "key:root/1"})
    assert _import(audit_app, line.encode() + b"\n") == []
    chained = _chained(tmp_path, "key.generate")
    assert _import(audit_app, chained + line.encode() + b"\n") == []
    (tmp_path / "old").mkdir()
    path = tmp_path / "old" / "k.jsonl"
    path.write_text(line + "\n")
    JsonLinesAudit(path, "max").write("ca.create-root", target="ca:CN=R")
    found = _import(audit_app, path.read_bytes())
    assert sorted(e.action for e in found) == ["offline.ca.create-root", "offline.key.generate"]


def test_a_log_from_before_chaining_is_imported(audit_app: Flask, tmp_path: Path) -> None:
    """Lines as the signer wrote them before logs were chained, then chained ones."""
    path = tmp_path / "k.jsonl"
    old = [
        {"action": "ceremony.init-store", "actor": "max via aineca-signer", "store": "root"},
        {
            "action": "key.generate",
            "actor": "max via aineca-signer",
            "store": "root",
            "key_id": "aa",
        },
        {"action": "ceremony.create-root", "actor": "max via aineca-signer", "store": "root"},
        {
            "action": "key.destroy",
            "actor": "max via aineca-signer",
            "store": "root",
            "key_id": "aa",
        },
    ]
    path.write_text("".join(json.dumps(line) + "\n" for line in old))
    log = JsonLinesAudit(path, "max via aineca-signer")
    log.write("key.destroy", target="key:root/bb", outcome="requested")
    log.write("key.destroy", target="key:root/bb")
    found = _import(audit_app, path.read_bytes())
    assert sorted(e.action for e in found) == [
        "offline.ceremony.create-root",
        "offline.ceremony.init-store",
        "offline.key.destroy",
        "offline.key.destroy",
        "offline.key.destroy",
        "offline.key.generate",
    ]
    (tmp_path / "late").mkdir()
    late = _chained(tmp_path / "late", "key.generate")
    unchained = json.dumps({"action": "ceremony.create-root", "actor": "max"}).encode()
    assert _import(audit_app, late + unchained + b"\n") == []
    assert _import(audit_app, _chained(tmp_path / "late", "ceremony.create-root")) == []


def test_a_huge_log_is_refused(audit_app: Flask, tmp_path: Path) -> None:
    log = JsonLinesAudit(tmp_path / "big.jsonl", "max")
    for number in range(2100):
        log.write("key.generate", target=f"key:root/{number}")
    with audit_app.app_context():
        with pytest.raises(audit.LogImportError):
            audit.import_key_event_log(
                get_session(), (tmp_path / "big.jsonl").read_bytes(), actor="c", name="big"
            )
        get_session().rollback()


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SignerStore]:
    with signer_store(tmp_path_factory.mktemp("signer") / "store") as made:
        yield made


def _committed(action: str) -> int:
    """How many entries of ``action`` another connection sees: only committed ones."""
    with Session(get_engine()) as other:
        return len(other.scalars(select(AuditEntry).where(AuditEntry.action == action)).all())


class _Queue:
    """A queue that notes what was committed when a job came."""

    def __init__(self, action: str) -> None:
        self.action = action
        self.seen: list[int] = []
        self.jobs: list[object] = []

    def enqueue(self, *args: object, **kwargs: object) -> None:
        self.seen.append(_committed(self.action))
        self.jobs.append(kwargs.get("job_id"))


def test_sending_again_is_recorded_before_it_is_done(
    db_app: Flask, keys: SignerStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_app.config["WTF_CSRF_ENABLED"] = False
    install(db_app, keys)
    add_profile(db_app)
    sign_in(db_app, db_app.test_client(), "sam", ("subscriber",))
    rita = db_app.test_client()
    sign_in(db_app, rita, "rita", ("ra",))
    rule(db_app, "web", 1, ["rita"])
    allow(db_app, "sam", ["web"])
    number = file_request(db_app, "sam", make_csr("www.example.org", ["www.example.org"]))
    other = file_request(db_app, "sam", make_csr("mail.example.org", ["mail.example.org"]))
    assert approve(db_app, number, "rita")
    queue = _Queue("request.send")
    monkeypatch.setattr(registration, "get_queue", lambda name: queue)
    try:
        assert rita.post(f"/ra/requests/{number}/send").status_code == 303
        assert queue.seen == [1]
        # Not approved: nothing sent, nothing recorded.
        rita.post(f"/ra/requests/{other}/send")
        api = rita.post(
            f"/api/v1/registration/requests/{other}/signing",
            headers=api_headers(db_app, "rita"),
            content_type="application/json",
        )
        assert api.status_code == 409
        assert queue.seen == [1]
        with db_app.app_context():
            assert _committed("request.send") == 1
        # Then a CRL asked for by hand.
        with db_app.app_context():
            session = get_session()
            ca = session.scalars(select(CertificateAuthority)).first()
            assert ca is not None
            crl = _Queue("ca.publish")
            monkeypatch.setattr(revocation, "get_queue", lambda name: crl)
            assert revocation.publish_now(session, ca, actor="carl")
        assert crl.seen[0] == 1
    finally:
        service.detach()


def test_a_checkpoint_is_recorded_before_it_is_asked_for(
    audit_app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_app.config.update(AUDIT_KEYSTORE="audit", AUDIT_KEY_ID="ab")
    queue = _Queue("audit.checkpoint")
    monkeypatch.setattr(checkpoint, "get_queue", lambda name: queue)
    with audit_app.app_context():
        job = checkpoint.request_checkpoint(get_session(), actor="carl")
        entry = audit.list_entries(get_session(), audit.EntryFilter(actor="carl"))[0]
    assert queue.seen == [1]
    assert queue.jobs == [job] == [entry.details["job"]]


def test_the_timer_asks_again_only_once_its_checkpoint_is_taken(audit_app: Flask) -> None:
    audit_app.config.update(AUDIT_KEYSTORE="timer-test", AUDIT_KEY_ID="ab")
    with audit_app.app_context():
        queue = get_queue(checkpoint.SIGNER_QUEUE_PREFIX + "timer-test")
        queue.empty()
        try:
            session = get_session()
            first = checkpoint.request_checkpoint(session, actor="timer", timer=True)
            assert first == checkpoint.TIMER_JOB_ID
            assert checkpoint.request_checkpoint(session, actor="timer", timer=True) is None
            assert len(audit.list_entries(session, audit.EntryFilter(actor="timer"))) == 1
            job = queue.fetch_job(first)
            assert job is not None
            job.set_status(JobStatus.FINISHED)
            assert checkpoint.request_checkpoint(session, actor="timer", timer=True) == first
            assert len(audit.list_entries(session, audit.EntryFilter(actor="timer"))) == 2
        finally:
            left = queue.fetch_job(checkpoint.TIMER_JOB_ID)
            if left is not None:
                left.delete()
            queue.empty()


def test_the_signer_cli_writes_only_offline_actions() -> None:
    """The list an import accepts is what the signer's command line writes."""
    source = (Path(__file__).parents[2] / "src/aineca/signer/main.py").read_text()
    written = set(re.findall(r'_requested\(ctx, "([a-z.-]+)"', source))
    written |= {f"ca.{step}" for step in re.findall(r'_certify\(\s*ctx,\s*"([a-z-]+)"', source)}
    written |= set(re.findall(r'audit\.write\(\s*"([a-z.-]+)"', source))
    syslog = (Path(__file__).parents[2] / "src/aineca/audit/syslog.py").read_text()
    written |= set(re.findall(r'"(audit\.syslog\.[a-z]+)"', syslog))
    assert written <= audit.OFFLINE_ACTIONS
    keystore = (Path(__file__).parents[2] / "src/aineca/keystore").rglob("*.py")
    for path in keystore:
        written |= {f"key.{a}" for a in re.findall(r'KeyEvent\(\s*"([a-z-]+)"', path.read_text())}
    assert "key.destroy" in written
    assert written == audit.OFFLINE_ACTIONS
