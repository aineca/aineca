# SPDX-License-Identifier: GPL-3.0-or-later
"""Where the signer and the ceremonies record key events, for now.

Each event is one JSON line appended to a file private to the signer's user,
and synced to disk before the operation goes on. The tamper-evident audit
chain (ADR 0010) replaces this file later in phase 1; its entries will be
imported into it.
"""

from __future__ import annotations

import datetime
import json
import os
from collections.abc import Mapping
from pathlib import Path

from aineca.keystore import KeyEvent


class JsonLinesAudit:
    """Append key events to a JSON Lines file (mode 0600)."""

    def __init__(self, path: Path, actor: str) -> None:
        """Choose the file.

        Args:
            path: The audit file; created if missing.
            actor: Who acts: the system user and the tool, for the record.
        """
        self.path = path
        self.actor = actor

    def record(self, event: KeyEvent) -> None:
        """Append and sync one event.

        Args:
            event: The event.
        """
        line = {
            "time": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
            "actor": self.actor,
            "action": f"key.{event.action}",
            "outcome": event.outcome,
            "store": event.key.store,
            "key_id": event.key.key_id,
            "label": event.key.label,
            "algorithm": event.key.algorithm.value,
            "public_key_sha256": event.public_key_sha256,
            "reason": event.reason,
        }
        self.write(line)

    def write(self, entry: Mapping[str, object]) -> None:
        """Append and sync any entry (ceremony steps use it too).

        Args:
            entry: A JSON-serialisable mapping.
        """
        data = (json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n").encode()
        descriptor = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(descriptor, data)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
