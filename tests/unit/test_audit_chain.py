# SPDX-License-Identifier: GPL-3.0-or-later
"""The audit chain's format, the offline key event log and the syslog copy."""

from __future__ import annotations

import datetime
import hashlib
import json
import socket
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa

from aineca import audit
from aineca.audit import chain, syslog
from aineca.signer.audit import JsonLinesAudit

FIELDS = {
    "seq": 1,
    "time": "2026-12-15T09:30:00.000001Z",
    "actor": "max",
    "action": "key.generate",
    "outcome": "done",
    "target": "key:issuing/ab",
    "details": {"label": "éte", "n": 3, "ok": True, "none": None, "list": [1, "a"]},
    "prev": chain.GENESIS.hex(),
}


def test_entry_hash_is_stable_and_covers_every_field() -> None:
    digest = chain.entry_hash(FIELDS)
    expected = hashlib.sha256(
        chain.ENTRY_PREFIX
        + json.dumps(FIELDS, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).digest()
    assert digest == expected
    for name in FIELDS:
        changed = dict(FIELDS)
        changed[name] = "x" if name != "seq" else 2
        assert chain.entry_hash(changed) != digest, name


@pytest.mark.parametrize(
    "bad", [{"details": {"f": 1.5}}, {"details": {"b": b"x"}}, {"details": {1: "a"}}]
)
def test_values_that_would_not_hash_the_same_are_refused(bad: dict[str, object]) -> None:
    with pytest.raises(chain.AuditFormatError):
        chain.entry_hash({**FIELDS, **bad})


def test_entry_needs_exactly_its_fields() -> None:
    with pytest.raises(chain.AuditFormatError, match="exactly"):
        chain.entry_hash({**FIELDS, "extra": 1})
    with pytest.raises(chain.AuditFormatError, match="exactly"):
        chain.entry_hash({k: v for k, v in FIELDS.items() if k != "prev"})


def test_times_are_utc_with_microseconds() -> None:
    paris = datetime.timezone(datetime.timedelta(hours=1))
    moment = datetime.datetime(2026, 12, 15, 10, 30, 0, 42, tzinfo=paris)
    assert chain.format_time(moment) == "2026-12-15T09:30:00.000042Z"
    with pytest.raises(chain.AuditFormatError):
        chain.format_time(datetime.datetime(2026, 12, 15))  # noqa: DTZ001


def test_checkpoint_statement_cannot_pass_for_der() -> None:
    statement = chain.checkpoint_statement(7, "ab" * 32, "2026-12-15T09:30:00.000000Z", None)
    assert statement.startswith(b"AINECA audit checkpoint v1\n")
    assert statement[0] != 0x30
    assert b'"previous":null' in statement


def _keys() -> list[tuple[str, object]]:
    return [
        ("ecdsa-sha384", ec.generate_private_key(ec.SECP384R1())),
        ("ecdsa-sha512", ec.generate_private_key(ec.SECP521R1())),
        ("rsa-pkcs1-sha384", rsa.generate_private_key(public_exponent=65537, key_size=3072)),
        ("rsa-pss-sha384", rsa.generate_private_key(public_exponent=65537, key_size=3072)),
        ("ml-dsa", mldsa.MLDSA87PrivateKey.generate()),
    ]


def _sign(mechanism: str, key: object, data: bytes) -> bytes:
    if mechanism.startswith("ecdsa"):
        digest = hashes.SHA384() if mechanism == "ecdsa-sha384" else hashes.SHA512()
        return key.sign(data, ec.ECDSA(digest))  # type: ignore[attr-defined]
    if mechanism == "rsa-pkcs1-sha384":
        return key.sign(data, padding.PKCS1v15(), hashes.SHA384())  # type: ignore[attr-defined]
    if mechanism == "rsa-pss-sha384":
        pss = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48)
        return key.sign(data, pss, hashes.SHA384())  # type: ignore[attr-defined]
    return key.sign(data)  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("mechanism", "key"), _keys(), ids=lambda v: v if isinstance(v, str) else ""
)
def test_signatures_verify_with_the_public_key_alone(mechanism: str, key: object) -> None:
    data = b"statement"
    signature = _sign(mechanism, key, data)
    spki = key.public_key().public_bytes(  # type: ignore[attr-defined]
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert chain.verify_signature(spki, mechanism, data, signature)
    assert not chain.verify_signature(spki, mechanism, b"other", signature)
    assert not chain.verify_signature(spki, "unknown", data, signature)
    assert not chain.verify_signature(b"not a key", mechanism, data, signature)
    wrong = "ml-dsa" if mechanism != "ml-dsa" else "ecdsa-sha384"
    assert not chain.verify_signature(spki, wrong, data, signature)


# Offline key event log ------------------------------------------------------


def test_key_event_log_is_chained(tmp_path: Path) -> None:
    log = JsonLinesAudit(tmp_path / "key-events.jsonl", "max via aineca-signer")
    log.write("keystore.create", target="keystore:root")
    log.write("key.generate", target="key:root/aa", details={"label": "root"})
    data = (tmp_path / "key-events.jsonl").read_bytes()
    lines = audit._offline_lines(data)
    assert [fields["seq"] for _, _, fields, _ in lines] == [1, 2]
    assert all(chained for *_, chained in lines)
    assert (tmp_path / "key-events.jsonl").stat().st_mode & 0o777 == 0o600


def _tampered(data: bytes, old: bytes, new: bytes) -> bytes:
    assert old in data
    return data.replace(old, new, 1)


def test_changed_removed_or_reordered_lines_are_found(tmp_path: Path) -> None:
    path = tmp_path / "key-events.jsonl"
    log = JsonLinesAudit(path, "max")
    for label in ("one", "two", "three"):
        log.write("key.generate", details={"label": label})
    data = path.read_bytes()
    lines = data.splitlines(keepends=True)
    with pytest.raises(audit.LogImportError, match="line 2 was changed"):
        audit._offline_lines(_tampered(data, b'"label": "two"', b'"label": "TWO"'))
    with pytest.raises(audit.LogImportError, match="lines before it were changed"):
        audit._offline_lines(lines[0] + lines[2])
    with pytest.raises(audit.LogImportError, match="lines before it were changed"):
        audit._offline_lines(lines[1] + lines[0] + lines[2])
    broken = json.loads(lines[2])
    del broken["hash"]
    with pytest.raises(audit.LogImportError, match="lost its hash"):
        audit._offline_lines(lines[0] + lines[1] + json.dumps(broken).encode())
    with pytest.raises(audit.LogImportError, match="not JSON"):
        audit._offline_lines(b"{nope\n")
    with pytest.raises(audit.LogImportError, match="empty"):
        audit._offline_lines(b"\n")


def test_log_from_before_chaining_is_continued(tmp_path: Path) -> None:
    """A log written by the step 3 build has lines without hashes."""
    path = tmp_path / "key-events.jsonl"
    path.write_text('{"action": "key.generate", "actor": "max", "store": "root", "key_id": "aa"}\n')
    JsonLinesAudit(path, "max").write("ca.create-root", target="ca:CN=Root")
    lines = audit._offline_lines(path.read_bytes())
    assert [chained for *_, chained in lines] == [False, True]
    assert lines[1][2]["seq"] == 2


# Syslog copy ---------------------------------------------------------------

ENTRY = {**FIELDS, "hash": "cd" * 32, "actor": 'Max "the" admin]', "outcome": "refused"}


def test_rfc5424_message() -> None:
    target = syslog.parse_target("udp:127.0.0.1:514", "authpriv", "aineca@32473")
    message = syslog.rfc5424(ENTRY, target, hostname="ca1").decode()
    header, _, rest = message.partition(" [")
    assert header.startswith("<84>1 2026-12-15T09:30:00.000001Z ca1 aineca-audit ")  # 10*8+4
    assert header.endswith(" key.generate")
    sd, _, msg = rest.partition("] {")
    assert 'seq="1"' in sd
    assert 'actor="Max \\"the\\" admin\\]"' in sd
    decoded = json.loads("{" + msg)
    assert decoded["aineca_audit"] == 1
    assert decoded["hash"] == "cd" * 32
    assert decoded["details"]["label"] == "éte"


def test_notice_for_success() -> None:
    target = syslog.parse_target("off", "local3", "x@1")
    assert syslog.rfc5424({**ENTRY, "outcome": "done"}, target, "h").startswith(
        b"<157>1 "
    )  # 19*8+5


@pytest.mark.parametrize(
    ("text", "facility", "sd_id"),
    [
        ("syslog", "authpriv", "aineca@32473"),
        ("udp:host", "authpriv", "aineca@32473"),
        ("tcp:host:99999", "authpriv", "aineca@32473"),
        ("unix:relative", "authpriv", "aineca@32473"),
        ("journald", "nope", "aineca@32473"),
        ("journald", "authpriv", "aineca"),
        ("journald", "authpriv", "a b@1"),
    ],
)
def test_bad_syslog_settings(text: str, facility: str, sd_id: str) -> None:
    with pytest.raises(syslog.SyslogConfigError):
        syslog.parse_target(text, facility, sd_id)


def test_ipv6_relay() -> None:
    assert syslog.parse_target("tcp:[::1]:6514", "audit", "a@1").address == ("::1", 6514)


def test_journal_payload_keeps_structured_data_as_fields() -> None:
    target = syslog.parse_target("journald", "authpriv", "aineca@32473")
    payload = syslog._journal_payload({**ENTRY, "details": {"text": "two\nlines"}}, target).decode()
    lines = payload.splitlines()
    assert "SYSLOG_IDENTIFIER=aineca-audit" in lines
    assert "SYSLOG_FACILITY=10" in lines
    assert "PRIORITY=4" in lines
    assert "AINECA_SEQ=1" in lines
    message = next(line for line in lines if line.startswith("MESSAGE="))
    assert json.loads(message.removeprefix("MESSAGE="))["details"]["text"] == "two\nlines"
    assert 'AINECA_SD=[aineca@32473 seq="1" action="key.generate"' in payload


def test_journal_payload_with_a_line_break_uses_the_binary_form() -> None:
    target = syslog.parse_target("journald", "authpriv", "aineca@32473")
    payload = syslog._journal_payload({**ENTRY, "actor": "two\nlines"}, target)
    assert b"AINECA_ACTOR\n" + (9).to_bytes(8, "little") + b"two\nlines\n" in payload
    assert b"AINECA_ACTOR=" not in payload


def test_datagram_and_stream_transports(tmp_path: Path) -> None:
    path = str(tmp_path / "log.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
        server.bind(path)
        syslog.send(ENTRY, syslog.parse_target(f"unix:{path}", "authpriv", "a@1"))
        assert server.recv(65536).startswith(b"<84>1 ")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        syslog.send(ENTRY, syslog.parse_target(f"udp:127.0.0.1:{port}", "authpriv", "a@1"))
        assert server.recv(65536).startswith(b"<84>1 ")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        syslog.send(ENTRY, syslog.parse_target(f"tcp:127.0.0.1:{port}", "authpriv", "a@1"))
        connection, _ = server.accept()
        with connection:
            data = connection.recv(65536)
        length, _, message = data.partition(b" ")
        assert int(length) == len(message)
        assert message.startswith(b"<84>1 ")


def test_offline_log_records_a_syslog_outage_once(tmp_path: Path) -> None:
    path = tmp_path / "key-events.jsonl"
    log = JsonLinesAudit(path, "max")
    syslog._copier.target = syslog.parse_target(
        f"unix:{tmp_path / 'missing.sock'}", "authpriv", "a@1"
    )
    try:
        log.write("key.generate", details={"label": "one"})
        log.write("key.generate", details={"label": "two"})
        lines = [json.loads(line) for line in path.read_text().splitlines()]
        assert [line["action"] for line in lines] == [
            "key.generate",
            "audit.syslog.failed",
            "key.generate",
        ]
        sock = tmp_path / "back.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
            server.bind(str(sock))
            syslog._copier.target = syslog.parse_target(f"unix:{sock}", "authpriv", "a@1")
            log.write("key.generate", details={"label": "three"})
        lines = [json.loads(line) for line in path.read_text().splitlines()]
        assert lines[-1]["action"] == "audit.syslog.restored"
        assert lines[-1]["details"] == {"lost": 2}
        audit._offline_lines(path.read_bytes())  # still a valid chain
    finally:
        syslog.disable()
