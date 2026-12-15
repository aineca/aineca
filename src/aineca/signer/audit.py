# SPDX-License-Identifier: GPL-3.0-or-later
"""Where the signer and the ceremonies record what they do (ADR 0026).

On a host with the database, every step goes straight into the audit chain
(:class:`DatabaseAudit`). On an offline root machine, it goes into a key event
log (:class:`JsonLinesAudit`): one JSON line per step, chained so that no
earlier line can be changed unnoticed, synced to disk before the operation
goes on, and imported into the chain later from the web or the API. Either
way, each entry is also copied to syslog.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Protocol

from sqlalchemy import Engine
from sqlalchemy.orm import Session

from aineca import audit
from aineca.audit import syslog
from aineca.audit.chain import entry_hash, format_time, now
from aineca.keystore import KeyEvent


def key_target(store: str, key_id: str) -> str:
    """Name a key as an audit target.

    Args:
        store: The key store.
        key_id: The key's identifier.

    Returns:
        ``key:<store>/<key id>``.
    """
    return f"key:{store}/{key_id}"


class CeremonyAudit(Protocol):
    """Records key events and ceremony steps."""

    actor: str

    def record(self, event: KeyEvent) -> None:
        """Record a key event (the :class:`aineca.keystore.AuditSink` protocol)."""

    def write(
        self,
        action: str,
        *,
        target: str = "",
        outcome: str = "done",
        details: Mapping[str, Any] | None = None,
    ) -> None:
        """Record one step."""


def _event_fields(event: KeyEvent) -> dict[str, Any]:
    return {
        "action": f"key.{event.action}",
        "target": key_target(event.key.store, event.key.key_id),
        "outcome": event.outcome,
        "details": {
            "label": event.key.label,
            "algorithm": event.key.algorithm.value,
            "public_key_sha256": event.public_key_sha256,
            "reason": event.reason,
        },
    }


class DatabaseAudit:
    """Append each step to the audit chain, committed before going on."""

    def __init__(self, engine: Engine, actor: str) -> None:
        """Choose the database.

        Args:
            engine: The database engine.
            actor: Who acts: the system user and the command.
        """
        self.engine = engine
        self.actor = actor

    def record(self, event: KeyEvent) -> None:
        """Record a key event.

        Args:
            event: The event.
        """
        self.write(**_event_fields(event))

    def write(
        self,
        action: str,
        *,
        target: str = "",
        outcome: str = "done",
        details: Mapping[str, Any] | None = None,
    ) -> None:
        """Append and commit one entry.

        Args:
            action: What happens.
            target: What it happens to.
            outcome: ``done``, ``requested``, ``failed`` or ``refused``.
            details: Further facts.
        """
        with Session(self.engine) as session:
            audit.record(
                session,
                actor=self.actor,
                action=action,
                target=target,
                outcome=outcome,
                details=details,
            )
            session.commit()


class JsonLinesAudit:
    """Append each step to a chained key event log (mode 0600).

    Each line holds the entry's fields, ``prev`` (SHA-256 of every byte before
    the line) and ``hash`` (the entry hash of :mod:`aineca.audit.chain`).
    Logs written before chaining have lines without them; chaining starts
    after them.
    """

    def __init__(self, path: Path, actor: str) -> None:
        """Choose the file.

        Args:
            path: The log; created if missing.
            actor: Who acts: the system user and the command.
        """
        self.path = path
        self.actor = actor

    def record(self, event: KeyEvent) -> None:
        """Record a key event.

        Args:
            event: The event.
        """
        self.write(**_event_fields(event))

    def write(
        self,
        action: str,
        *,
        target: str = "",
        outcome: str = "done",
        details: Mapping[str, Any] | None = None,
    ) -> None:
        """Append, sync, then copy to syslog one entry.

        Args:
            action: What happens.
            target: What it happens to.
            outcome: ``done``, ``requested``, ``failed`` or ``refused``.
            details: Further facts.
        """
        entry = self._append(action, target, outcome, dict(details or {}))
        syslog.deliver_now(entry, self._syslog_event)

    def _syslog_event(self, action: str, outcome: str, details: dict[str, Any]) -> None:
        self._append(action, "syslog", outcome, details)

    def _append(
        self, action: str, target: str, outcome: str, details: dict[str, Any]
    ) -> dict[str, Any]:
        descriptor = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            # Two ceremonies at once must not both chain to the same line.
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            with os.fdopen(descriptor, "r+b", closefd=False) as handle:
                handle.seek(0)
                before = handle.read()
            if before and not before.endswith(b"\n"):
                os.write(descriptor, b"\n")
                before += b"\n"
            fields: dict[str, Any] = {
                "seq": sum(1 for line in before.splitlines() if line.strip()) + 1,
                "time": format_time(now()),
                "actor": self.actor,
                "action": action,
                "outcome": outcome,
                "target": target,
                "details": details,
                "prev": hashlib.sha256(before).hexdigest(),
            }
            fields["hash"] = entry_hash(fields).hex()
            line = json.dumps(fields, ensure_ascii=False, sort_keys=True) + "\n"
            os.write(descriptor, line.encode())
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return fields
