# SPDX-License-Identifier: GPL-3.0-or-later
"""The audit chain (ADR 0010, ADR 0026): append, verify, import, checkpoint.

Every action on a key or a CA, and every security-relevant action of the
application, is appended with :func:`record` in the same transaction as the
action itself. :func:`verify` recomputes the chain and checks the signed
checkpoints. :func:`import_key_event_log` brings an offline machine's key
event log into the chain.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Final

from sqlalchemy import Connection, select, text
from sqlalchemy.orm import Session

from aineca.audit import syslog
from aineca.audit.chain import (
    GENESIS,
    AuditFormatError,
    canonical,
    checkpoint_statement,
    entry_hash,
    format_time,
    now,
    verify_signature,
)
from aineca.inputs import visible
from aineca.models.audit import AuditCheckpoint, AuditEntry, AuditHead

__all__ = [
    "OUTCOMES",
    "AuditCheckpoint",
    "AuditEntry",
    "AuditFormatError",
    "EntryFilter",
    "ImportResult",
    "LogImportError",
    "Problem",
    "Status",
    "VerifyReport",
    "checkpoint_for",
    "entry_fields",
    "import_key_event_log",
    "list_checkpoints",
    "list_entries",
    "record",
    "status",
    "verify",
]

OUTCOMES: Final = frozenset({"done", "requested", "failed", "refused"})
_BATCH = 1000


def entry_fields(entry: AuditEntry) -> dict[str, Any]:
    """Return the fields an entry's hash covers.

    Args:
        entry: The entry, as stored.

    Returns:
        The fields, ready for :func:`aineca.audit.chain.entry_hash`.
    """
    return {
        "seq": entry.seq,
        "time": format_time(entry.time),
        "actor": entry.actor,
        "action": entry.action,
        "outcome": entry.outcome,
        "target": entry.target,
        "details": entry.details,
        "prev": entry.prev_hash.hex(),
    }


def record(
    session: Session,
    *,
    actor: str,
    action: str,
    target: str = "",
    outcome: str = "done",
    details: Mapping[str, Any] | None = None,
    imported_from: bytes | None = None,
) -> AuditEntry:
    """Append an entry to the chain, in the caller's transaction.

    The head row is locked until the transaction ends, so concurrent appends
    wait for each other and get consecutive numbers. The caller commits; if
    the action is rolled back, so is its entry.

    Args:
        session: The database session.
        actor: Who acts, such as a user name or ``aineca-signer@issuing``.
        action: What happens, dotted, such as ``key.generate``.
        target: What it happens to, such as ``key:issuing/3f2a…``.
        outcome: ``done``, ``requested``, ``failed`` or ``refused``.
        details: Further facts, as JSON without floats.
        imported_from: SHA-256 of the offline log line this entry copies.

    Returns:
        The new entry.

    Raises:
        AuditFormatError: If a value cannot go into the chain.
    """
    if not actor or not action:
        raise AuditFormatError("an audit entry needs an actor and an action")
    if outcome not in OUTCOMES:
        raise AuditFormatError(f"unknown outcome {outcome!r}")
    # The head is locked until the transaction ends, and only the tables' owner
    # moves it: a trigger does so when the entry is added (ADR 0042).
    head_seq, head_hash = session.execute(
        text("SELECT seq, hash FROM aineca_audit_lock_head()")
    ).one()
    entry = AuditEntry(
        seq=head_seq + 1,
        time=now(),
        # One line each in every log, whatever was typed.
        actor=visible(actor),
        action=visible(action),
        outcome=outcome,
        target=visible(target),
        details=dict(details or {}),
        prev_hash=bytes(head_hash),
        imported_from=imported_from,
    )
    entry.hash = entry_hash(entry_fields(entry))
    session.add(entry)
    session.flush()
    # The trigger moved the head: a copy read earlier in this session is stale.
    for instance in list(session.identity_map.values()):
        if isinstance(instance, AuditHead):
            session.expire(instance)
    syslog.queue(session, {**entry_fields(entry), "hash": entry.hash.hex()})
    return entry


@dataclass(frozen=True)
class Status:
    """Where the chain stands.

    Attributes:
        entries: The number of entries.
        last_checkpoint: The latest checkpoint, if any.
        unsigned: Entries after the latest checkpoint.
    """

    entries: int
    last_checkpoint: AuditCheckpoint | None
    unsigned: int


def status(session: Session) -> Status:
    """Count the entries and find the latest checkpoint.

    Args:
        session: The database session.

    Returns:
        The chain's status.
    """
    head = session.get(AuditHead, 1)
    entries = head.seq if head else 0
    last = session.execute(
        select(AuditCheckpoint).order_by(AuditCheckpoint.seq.desc()).limit(1)
    ).scalar_one_or_none()
    return Status(entries, last, unsigned_after(session, last, entries))


# The entry the signer adds for each checkpoint, so that syslog keeps a copy.
CHECKPOINT_NOTE: Final = "audit.checkpoint"


def unsigned_after(session: Session, last: AuditCheckpoint | None, head_seq: int) -> int:
    """Count the entries a new checkpoint would cover, notes aside.

    The signer's note for the latest checkpoint is no reason to sign again:
    otherwise there would always be one entry to sign.

    Args:
        session: The database session.
        last: The latest checkpoint, if any.
        head_seq: The number of the chain's last entry.

    Returns:
        How many entries wait for a checkpoint.
    """
    if last is None:
        return head_seq
    digest = hashlib.sha256(last.statement).hexdigest()
    notes = session.execute(
        select(AuditEntry.actor, AuditEntry.details).where(
            AuditEntry.seq > last.seq,
            AuditEntry.action == CHECKPOINT_NOTE,
            AuditEntry.outcome == "done",
        )
    ).all()
    own = sum(
        1
        for actor, details in notes
        if actor.startswith("aineca-signer@")
        and isinstance(details, dict)
        and type(details.get("seq")) is int
        and details["seq"] == last.seq
        and details.get("statement_sha256") == digest
    )
    return head_seq - last.seq - own


def checkpoint_for(entry: AuditEntry) -> AuditCheckpoint | None:
    """Find the first checkpoint covering an entry.

    Args:
        entry: The entry.

    Returns:
        The checkpoint, or ``None`` if the entry is not signed yet.
    """
    from sqlalchemy.orm import object_session  # noqa: PLC0415

    session = object_session(entry)
    if session is None:
        return None
    return session.execute(
        select(AuditCheckpoint)
        .where(AuditCheckpoint.seq >= entry.seq)
        .order_by(AuditCheckpoint.seq)
        .limit(1)
    ).scalar_one_or_none()


# Verification -------------------------------------------------------------


@dataclass(frozen=True)
class Problem:
    """One thing wrong with the chain.

    Attributes:
        seq: The entry or checkpoint's entry number concerned.
        message: What is wrong, in English (also logged).
        kind: ``entry`` or ``checkpoint``.
    """

    seq: int
    message: str
    kind: str = "entry"


@dataclass
class VerifyReport:
    """The result of :func:`verify`.

    Attributes:
        entries: Entries checked.
        checkpoints: Checkpoints checked.
        signed_up_to: The last entry covered by a valid checkpoint.
        key_fingerprints: SHA-256 of each audit public key seen, in order.
        problems: What is wrong; empty when the chain verifies.
    """

    entries: int = 0
    checkpoints: int = 0
    signed_up_to: int = 0
    key_fingerprints: list[str] = field(default_factory=list)
    problems: list[Problem] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """Whether the chain verifies."""
        return not self.problems


def _entries(session: Session) -> Iterator[AuditEntry]:
    last = 0
    while True:
        batch = (
            session.execute(
                select(AuditEntry)
                .where(AuditEntry.seq > last)
                .order_by(AuditEntry.seq)
                .limit(_BATCH)
            )
            .scalars()
            .all()
        )
        if not batch:
            return
        yield from batch
        last = batch[-1].seq
        session.expunge_all()


def _check_checkpoint(
    checkpoint: AuditCheckpoint, hashes_by_seq: Mapping[int, bytes], previous: bytes | None
) -> str | None:
    """Return what is wrong with a checkpoint, or ``None``."""
    if hashes_by_seq.get(checkpoint.seq) != checkpoint.entry_hash:
        return "the checkpoint does not match the entry it names"
    if checkpoint.previous_statement_sha256 != previous:
        return "the checkpoint does not follow the previous one"
    expected = checkpoint_statement(
        checkpoint.seq,
        checkpoint.entry_hash.hex(),
        format_time(checkpoint.time),
        previous.hex() if previous else None,
    )
    if checkpoint.statement != expected:
        return "the checkpoint's statement does not match its fields"
    if not verify_signature(
        checkpoint.public_key, checkpoint.mechanism, checkpoint.statement, checkpoint.signature
    ):
        return "the checkpoint's signature is not valid"
    return None


def verify(session: Session) -> VerifyReport:
    """Recompute every hash and check every checkpoint.

    This proves the chain is intact unless someone rewrote it and signed new
    checkpoints with an audit key of their own: compare the key fingerprints
    in the report with the ones recorded at the key ceremony.

    It reads the whole chain in one snapshot of the database, read only:
    entries written meanwhile are not mistaken for a broken chain.

    Args:
        session: The database session; only its database is used.

    Returns:
        The report.
    """
    bind = session.get_bind()
    engine = bind.engine if isinstance(bind, Connection) else bind
    # The snapshot holds back PostgreSQL's cleanup while it lasts: the pages and
    # the API leave it to the job worker (aineca.audit.verification).
    with engine.connect() as connection:
        snapshot = connection.execution_options(
            isolation_level="REPEATABLE READ", postgresql_readonly=True
        )
        with Session(bind=snapshot) as reader:
            return _verify_snapshot(reader)


def _verify_snapshot(session: Session) -> VerifyReport:
    report = VerifyReport()
    checkpoint_seqs = set(session.execute(select(AuditCheckpoint.seq)).scalars())
    hashes_by_seq: dict[int, bytes] = {}
    prev = GENESIS
    expected_seq = 1
    for entry in _entries(session):
        report.entries += 1
        if entry.seq != expected_seq:
            report.problems.append(
                Problem(expected_seq, f"entries {expected_seq} to {entry.seq - 1} are missing")
            )
        expected_seq = entry.seq + 1
        if entry.prev_hash != prev:
            report.problems.append(Problem(entry.seq, "the entry does not follow the previous one"))
        try:
            computed = entry_hash(entry_fields(entry))
        except AuditFormatError as exc:
            report.problems.append(Problem(entry.seq, f"the entry cannot be hashed: {exc}"))
            computed = b""
        if computed != entry.hash:
            report.problems.append(Problem(entry.seq, "the entry was changed after it was written"))
        if entry.seq in checkpoint_seqs:
            hashes_by_seq[entry.seq] = entry.hash
        prev = entry.hash
    head = session.get(AuditHead, 1)
    if head is not None and (head.seq != expected_seq - 1 or head.hash != prev):
        report.problems.append(Problem(head.seq, "the chain's head does not match its last entry"))
    previous: bytes | None = None
    for checkpoint in session.execute(
        select(AuditCheckpoint).order_by(AuditCheckpoint.seq)
    ).scalars():
        report.checkpoints += 1
        fingerprint = hashlib.sha256(checkpoint.public_key).hexdigest()
        if fingerprint not in report.key_fingerprints:
            report.key_fingerprints.append(fingerprint)
        problem = _check_checkpoint(checkpoint, hashes_by_seq, previous)
        if problem:
            report.problems.append(Problem(checkpoint.seq, problem, "checkpoint"))
        elif not any(p.kind == "entry" and p.seq <= checkpoint.seq for p in report.problems):
            report.signed_up_to = checkpoint.seq
        previous = hashlib.sha256(checkpoint.statement).digest()
    return report


# Offline key event logs ---------------------------------------------------


class LogImportError(ValueError):
    """An offline key event log cannot be imported; the message says where."""


# What the signer's command line writes to an offline key event log: an import
# takes only these, each under ``offline.``, so that no line passes for an
# entry of AINECA's own.
OFFLINE_ACTIONS: Final = frozenset(
    {
        "keystore.create",
        "keystore.passphrase",
        "keystore.open",
        "key.generate",
        "key.destroy",
        "ca.create-root",
        "ca.sign-subordinate",
        "ca.create-request",
        "ca.create-crl",
        "signer.start",
        "signer.stop",
        "audit.syslog.failed",
        "audit.syslog.restored",
    }
)
# What it wrote before logs were chained (ADR 0026): taken only on unchained lines.
UNCHAINED_ACTIONS: Final = frozenset(
    {
        "ceremony.init-store",
        "ceremony.create-root",
        "ceremony.sign-subordinate",
        "ceremony.create-request",
        "key.generate",
        "key.destroy",
    }
)
OFFLINE_PREFIX: Final = "offline."
# The most lines a log may hold: each becomes an entry, written while the
# chain's head is held. A longer log is split on the offline machine.
MAX_OFFLINE_LINES: Final = 2000
# The largest log taken, in bytes: the application's request limit.
MAX_IMPORT: Final = 1024 * 1024


@dataclass(frozen=True)
class ImportResult:
    """What an import added.

    Attributes:
        lines: Lines in the log.
        added: Entries added to the chain.
        already: Lines imported before, skipped.
        unchained: Lines written before the log was chained (no hash).
        sha256: The log file's SHA-256.
    """

    lines: int
    added: int
    already: int
    unchained: int
    sha256: str


def _offline_lines(data: bytes) -> list[tuple[int, bytes, dict[str, Any], bool]]:
    """Parse and check an offline key event log.

    Each chained line carries ``prev``, the SHA-256 of every byte before it,
    and ``hash``, its entry hash: so no earlier line can be changed, removed
    or reordered unnoticed. Lines written before logs were chained have
    neither: they are taken only at the start of a log, and only when a
    chained line follows and so covers them. Every action is one the
    signer's command line writes.

    Args:
        data: The log file.

    Returns:
        For each line: its number, its bytes, its fields, whether chained.

    Raises:
        LogImportError: If the log is not UTF-8 JSON Lines, holds too many
            lines, or a line is not chained, does not verify or names
            another action.
    """
    lines: list[tuple[int, bytes, dict[str, Any], bool]] = []
    offset = 0
    split = data.splitlines(keepends=True)
    if sum(1 for raw in split if raw.strip()) > MAX_OFFLINE_LINES:
        raise LogImportError(
            f"the log has more than {MAX_OFFLINE_LINES} lines: start a new log file "
            "on the offline machine, and import each"
        )
    for number, raw in enumerate(split, start=1):
        if raw.strip():
            fields = _offline_fields(number, raw)
            chained = "hash" in fields
            if fields["action"] not in (OFFLINE_ACTIONS if chained else UNCHAINED_ACTIONS):
                raise LogImportError(f"line {number}: not an action of the offline machine")
            if chained:
                _check_chained(number, fields, hashlib.sha256(data[:offset]).hexdigest())
            elif "prev" in fields:
                raise LogImportError(f"line {number} has lost its hash")
            elif lines and lines[-1][3]:
                raise LogImportError(f"line {number} is not chained")
            lines.append((number, raw.rstrip(b"\r\n"), fields, chained))
        offset += len(raw)
    if not lines:
        raise LogImportError("the log is empty")
    if not lines[-1][3]:
        raise LogImportError(f"line {lines[-1][0]} is not chained")
    return lines


def _offline_fields(number: int, raw: bytes) -> dict[str, Any]:
    """Read one line of an offline log: a JSON object with an offline action."""
    try:
        fields = json.loads(raw)
    except (ValueError, RecursionError):
        raise LogImportError(f"line {number} is not JSON") from None
    if not isinstance(fields, dict):
        raise LogImportError(f"line {number} is not a JSON object")
    if _text(fields.get("action")) not in OFFLINE_ACTIONS | UNCHAINED_ACTIONS:
        raise LogImportError(f"line {number}: not an action of the offline machine")
    return fields


def _check_chained(number: int, fields: dict[str, Any], before: str) -> None:
    """Check a chained line against the bytes before it and its own hash."""
    body = {key: value for key, value in fields.items() if key != "hash"}
    if body.get("prev") != before:
        raise LogImportError(f"line {number}: the lines before it were changed")
    try:
        if entry_hash(body).hex() != fields.get("hash"):
            raise LogImportError(f"line {number} was changed after it was written")
    except AuditFormatError as exc:
        raise LogImportError(f"line {number}: {exc}") from None


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def import_and_commit(session: Session, data: bytes, *, actor: str, name: str) -> ImportResult:
    """Import a key event log and commit; when it does not verify, record the refusal.

    The page and the API both import this way.

    Args:
        session: The database session.
        data: The log file's bytes.
        actor: Who imports it.
        name: The file's name, for the record.

    Returns:
        What was added.

    Raises:
        LogImportError: If the log does not verify; only the refusal is committed.
    """
    try:
        result = import_key_event_log(session, data, actor=actor, name=name)
    except LogImportError as exc:
        session.rollback()
        record(
            session,
            actor=actor,
            action="audit.import",
            outcome="refused",
            target=f"file:{name}",
            details={"reason": str(exc)},
        )
        session.commit()
        raise
    session.commit()
    return result


def import_key_event_log(session: Session, data: bytes, *, actor: str, name: str) -> ImportResult:
    """Copy an offline machine's key event log into the chain.

    Each new line becomes an entry with the line's action, actor and target;
    its details keep the whole original line. Lines imported before are
    skipped, so the same log can be imported again as it grows. A summary
    entry (``audit.import``) records who imported what. The caller commits.

    Args:
        session: The database session.
        data: The log file's bytes.
        actor: Who imports it.
        name: The file's name, for the record.

    Returns:
        What was added.

    Raises:
        LogImportError: If the log does not verify; nothing is added then.
    """
    lines = _offline_lines(data)
    digest = hashlib.sha256(data).hexdigest()
    line_hashes = [hashlib.sha256(raw).digest() for _, raw, _, _ in lines]
    known = set(
        session.execute(
            select(AuditEntry.imported_from).where(AuditEntry.imported_from.in_(line_hashes))
        ).scalars()
    )
    added = 0
    for (number, raw, fields, chained), line_hash in zip(lines, line_hashes, strict=True):
        if line_hash in known:
            continue
        action = OFFLINE_PREFIX + _text(fields.get("action"))
        target = _text(fields.get("target"))
        if not target and fields.get("store"):
            target = f"key:{fields['store']}/{fields.get('key_id', '')}".rstrip("/")
        outcome = _text(fields.get("outcome"))
        try:
            original = json.loads(raw)
            canonical(original)
        except AuditFormatError:
            original = {"line": raw.decode("utf-8", "replace")}
        record(
            session,
            actor=OFFLINE_PREFIX + (_text(fields.get("actor")) or "unknown"),
            action=action,
            target=target,
            outcome=outcome if outcome in OUTCOMES else "done",
            details={
                "imported": {"by": actor, "file": name, "file_sha256": digest, "line": number},
                "chained": chained,
                "original": original,
            },
            imported_from=line_hash,
        )
        known.add(line_hash)
        added += 1
    record(
        session,
        actor=actor,
        action="audit.import",
        target=f"file:{name}",
        details={"file_sha256": digest, "lines": len(lines), "added": added},
    )
    return ImportResult(
        lines=len(lines),
        added=added,
        already=len(lines) - added,
        unchained=sum(1 for *_, chained in lines if not chained),
        sha256=digest,
    )


@dataclass(frozen=True)
class EntryFilter:
    """What to list: every field is optional.

    Attributes:
        action: Actions starting with this text (``key.`` lists key events).
        actor: Actors containing this text.
        target: Targets containing this text.
        outcome: This outcome only.
        before: Entries numbered below this one (the next page).
    """

    action: str = ""
    actor: str = ""
    target: str = ""
    outcome: str = ""
    before: int | None = None


def _like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def list_entries(session: Session, where: EntryFilter, limit: int = 50) -> list[AuditEntry]:
    """List entries, newest first.

    Args:
        session: The database session.
        where: The filter.
        limit: The most entries to return.

    Returns:
        The entries.
    """
    query = select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(limit)
    if where.action:
        query = query.where(AuditEntry.action.startswith(where.action, autoescape=True))
    if where.actor:
        query = query.where(AuditEntry.actor.ilike(f"%{_like(where.actor)}%", escape="\\"))
    if where.target:
        query = query.where(AuditEntry.target.ilike(f"%{_like(where.target)}%", escape="\\"))
    if where.outcome:
        query = query.where(AuditEntry.outcome == where.outcome)
    if where.before is not None:
        query = query.where(AuditEntry.seq < where.before)
    return list(session.execute(query).scalars())


def list_checkpoints(
    session: Session, before: int | None = None, limit: int = 50
) -> list[AuditCheckpoint]:
    """List checkpoints, newest first.

    Args:
        session: The database session.
        before: Checkpoints over entries numbered below this one.
        limit: The most checkpoints to return.

    Returns:
        The checkpoints.
    """
    query = select(AuditCheckpoint).order_by(AuditCheckpoint.seq.desc()).limit(limit)
    if before is not None:
        query = query.where(AuditCheckpoint.seq < before)
    return list(session.execute(query).scalars())
