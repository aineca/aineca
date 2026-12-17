# SPDX-License-Identifier: GPL-3.0-or-later
"""A copy of every audit entry for syslog (RFC 5424), for a SIEM such as Wazuh.

The chain in the database is the source of truth; syslog gets a copy once the
entry's transaction is committed, so a rolled-back action is never sent. A
syslog failure never blocks an operation: it is logged, and recorded in the
chain once when it starts (``audit.syslog.failed``) and once when copies get
through again (``audit.syslog.restored``, with the number lost).

Targets (``audit_syslog``):

- ``journald`` (default): the journal's native protocol. The message is the
  JSON entry; the structured data become journal fields (``AINECA_SEQ``…),
  which rsyslog's imjournal can forward as RFC 5424 structured data.
- ``unix:/path``: RFC 5424 datagrams to a local socket (rsyslog imuxsock).
- ``udp:host:port`` or ``tcp:host:port``: RFC 5424 to a syslog relay, over
  TCP with octet counting (RFC 6587). TLS (RFC 5425) is the relay's job.
- ``off``: no copy.
"""

from __future__ import annotations

import json
import logging
import os
import re
import socket
import struct
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import event
from sqlalchemy.orm import Session

from aineca.inputs import visible

log = logging.getLogger("aineca.audit")

APP_NAME: Final = "aineca-audit"
JOURNAL_SOCKET: Final = "/run/systemd/journal/socket"
PENDING: Final = "aineca_audit_pending"
FACILITIES: Final = {
    "kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6,
    "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11, "ntp": 12,
    "audit": 13, "alert": 14, "clock": 15, "local0": 16, "local1": 17, "local2": 18,
    "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}  # fmt: skip
NOTICE: Final = 5
WARNING: Final = 4
_SD_PARAMS: Final = ("seq", "action", "outcome", "actor", "target", "hash")
_TIMEOUT: Final = 2.0
# How long copies are given up after a network receiver made AINECA wait.
PAUSE_SECONDS: Final = 30.0
# What says the receiver does not keep up, or cannot be found: waiting for it
# again at once would only hold the next action up.
_BEHIND: Final = (BlockingIOError, TimeoutError, socket.gaierror)
_PORT: Final = re.compile(r"[0-9]{1,5}")


class SyslogConfigError(ValueError):
    """The syslog settings are invalid."""


@dataclass(frozen=True)
class Target:
    """Where copies go.

    Attributes:
        kind: ``journald``, ``unix``, ``udp``, ``tcp`` or ``off``.
        address: The socket path, or ``(host, port)``.
        facility: The syslog facility number.
        sd_id: The structured data element's identifier, ``name@PEN``.
    """

    kind: str
    address: str | tuple[str, int] | None
    facility: int
    sd_id: str


def parse_target(text: str, facility: str, sd_id: str) -> Target:
    """Validate the syslog settings.

    Args:
        text: ``journald``, ``unix:/path``, ``udp:host:port``,
            ``tcp:host:port`` or ``off``.
        facility: A facility name, such as ``authpriv`` or ``local0``.
        sd_id: The structured data identifier, such as ``aineca@32473``.

    Returns:
        The target.

    Raises:
        SyslogConfigError: If a setting is invalid.
    """
    if facility not in FACILITIES:
        raise SyslogConfigError(f"unknown syslog facility {facility!r}")
    name, _, pen = sd_id.partition("@")
    if not name or not pen.replace(".", "").isdigit() or any(c in sd_id for c in ' ="]'):
        raise SyslogConfigError(
            f"the structured data identifier must be name@number, not {sd_id!r}"
        )
    number = FACILITIES[facility]
    if text in {"journald", "off"}:
        return Target(text, None, number, sd_id)
    kind, _, rest = text.partition(":")
    if kind == "unix" and rest.startswith("/"):
        return Target("unix", rest, number, sd_id)
    if kind in {"udp", "tcp"}:
        host, _, port = rest.rpartition(":")
        if host and _PORT.fullmatch(port) and 0 < int(port) < 65536:  # noqa: PLR2004
            return Target(kind, (host.strip("[]"), int(port)), number, sd_id)
    raise SyslogConfigError(
        "audit_syslog must be journald, unix:/path, udp:host:port, tcp:host:port "
        f"or off, not {text!r}"
    )


def _sd_value(value: str) -> str:
    """Escape a structured data parameter value (RFC 5424, 6.3.3)."""
    return visible(value).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def message(entry: Mapping[str, Any]) -> str:
    """The JSON message: the whole entry, one line, for Wazuh's JSON decoder.

    Args:
        entry: The entry's fields and hash.

    Returns:
        The JSON text.
    """
    # What is hidden becomes \uXXXX, which JSON readers turn back.
    return visible(json.dumps({"aineca_audit": 1, **entry}, ensure_ascii=False, sort_keys=True))


def structured_data(entry: Mapping[str, Any], sd_id: str) -> str:
    """The RFC 5424 structured data element.

    Args:
        entry: The entry's fields and hash.
        sd_id: The element's identifier.

    Returns:
        For example ``[aineca@32473 seq="12" action="key.generate" …]``.
    """
    params = " ".join(f'{name}="{_sd_value(str(entry.get(name, "")))}"' for name in _SD_PARAMS)
    return f"[{sd_id} {params}]"


def severity(entry: Mapping[str, Any]) -> int:
    """Notice for what was done or requested, warning for a failure or refusal.

    Args:
        entry: The entry.

    Returns:
        The syslog severity.
    """
    return WARNING if entry.get("outcome") in {"failed", "refused"} else NOTICE


def rfc5424(entry: Mapping[str, Any], target: Target, hostname: str | None = None) -> bytes:
    """Format an entry as one RFC 5424 message.

    Args:
        entry: The entry's fields and hash.
        target: The target (facility and structured data identifier).
        hostname: The host name; this host's by default.

    Returns:
        The message, UTF-8.
    """
    priority = target.facility * 8 + severity(entry)
    host = (hostname or socket.gethostname() or "-")[:255]
    msgid = "".join(c for c in str(entry.get("action", "")) if 33 <= ord(c) <= 126)[:32] or "-"  # noqa: PLR2004
    header = f"<{priority}>1 {entry['time']} {host} {APP_NAME} {os.getpid()} {msgid}"
    return f"{header} {structured_data(entry, target.sd_id)} {message(entry)}".encode()


def _journal_payload(entry: Mapping[str, Any], target: Target) -> bytes:
    fields = {
        "MESSAGE": message(entry),
        "PRIORITY": str(severity(entry)),
        "SYSLOG_FACILITY": str(target.facility),
        "SYSLOG_IDENTIFIER": APP_NAME,
        "AINECA_SD_ID": target.sd_id,
        # The RFC 5424 element, ready for an rsyslog template to forward.
        "AINECA_SD": structured_data(entry, target.sd_id),
        **{f"AINECA_{name.upper()}": str(entry.get(name, "")) for name in _SD_PARAMS},
    }
    payload = bytearray()
    for key, value in fields.items():
        data = value.encode()
        if b"\n" in data:
            # The journal protocol's binary form, for a value with line breaks.
            payload += key.encode() + b"\n" + struct.pack("<Q", len(data)) + data + b"\n"
        else:
            payload += key.encode() + b"=" + data + b"\n"
    return bytes(payload)


def send(entry: Mapping[str, Any], target: Target) -> None:
    """Send one entry to the target.

    Args:
        entry: The entry's fields and hash.
        target: Where to send it.

    Raises:
        OSError: If it cannot be sent.
    """
    if target.kind == "off":
        return
    # A receiver that stops reading must not hold AINECA up (ADR 0026): a
    # datagram that does not fit in a local socket's queue fails at once, and
    # a network receiver gets a deadline.
    if target.kind == "journald":
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.sendto(_journal_payload(entry, target), JOURNAL_SOCKET)
        return
    data = rfc5424(entry, target)
    if isinstance(target.address, str):  # unix
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.sendto(data, target.address)
    elif target.address is None:  # pragma: no cover (journald and off returned above)
        return
    elif target.kind == "udp":
        host, port = target.address
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(_TIMEOUT)
            sock.sendto(data, (host, port))
    else:
        with socket.create_connection(target.address, timeout=_TIMEOUT) as sock:
            sock.sendall(f"{len(data)} ".encode() + data)


# Sending after commit, and recording failures ------------------------------


Recorder = Callable[[str, str, dict[str, Any]], None]
"""Records a syslog failure or recovery: action, outcome, details."""


def _database_recorder(bind: Any) -> Recorder:
    def recorder(action: str, outcome: str, details: dict[str, Any]) -> None:
        from aineca.audit import record  # noqa: PLC0415

        target = _copier.target
        with Session(bind=bind) as session:
            record(
                session,
                actor=APP_NAME,
                action=action,
                outcome=outcome,
                target=f"syslog:{target.kind if target else 'off'}",
                details=details,
            )
            session.commit()

    return recorder


class _Copier:
    """Sends committed entries and keeps track of failures (one per process)."""

    def __init__(self) -> None:
        self.target: Target | None = None
        self.failing = False
        self.lost = 0
        # After a receiver kept AINECA waiting, copies are given up until then.
        self.paused_until = 0.0
        self._lock = threading.Lock()

    def deliver(self, entries: list[dict[str, Any]], recorder: Recorder) -> None:
        target = self.target
        if target is None or target.kind == "off" or not entries:
            return
        if time.monotonic() < self.paused_until:
            with self._lock:
                self.lost += len(entries)
            return
        for index, entry in enumerate(entries):
            try:
                send(entry, target)
            except _BEHIND as exc:
                # The receiver does not keep up: the rest of the batch is lost
                # too, and after a wait, the next copies for a while.
                if not isinstance(exc, BlockingIOError):
                    self.paused_until = time.monotonic() + PAUSE_SECONDS
                self._failed(entry, exc, recorder, len(entries) - index)
                return
            except OSError as exc:
                self._failed(entry, exc, recorder, 1)
            else:
                self._succeeded(recorder)

    def _failed(
        self, entry: Mapping[str, Any], exc: OSError, recorder: Recorder, lost: int
    ) -> None:
        with self._lock:
            self.lost += lost
            first = not self.failing
            self.failing = True
        log.warning("audit entry %s not copied to syslog: %s", entry.get("seq"), exc)
        if first:
            self._record(
                recorder,
                "audit.syslog.failed",
                "failed",
                {"error": str(exc), "first_seq": entry.get("seq")},
            )

    def _succeeded(self, recorder: Recorder) -> None:
        with self._lock:
            if not self.failing:
                return
            lost, self.failing, self.lost = self.lost, False, 0
        self._record(recorder, "audit.syslog.restored", "done", {"lost": lost})

    @staticmethod
    def _record(recorder: Recorder, action: str, outcome: str, details: dict[str, Any]) -> None:
        try:
            recorder(action, outcome, details)
        except Exception:  # an audit copy must never break the caller
            log.exception("cannot record %s in the audit chain", action)


_copier = _Copier()


def configure(settings: Mapping[str, Any]) -> None:
    """Choose the target from the settings, for this process.

    Args:
        settings: The application settings.

    Raises:
        SyslogConfigError: If a syslog setting is invalid.
    """
    _copier.target = parse_target(
        settings["AUDIT_SYSLOG"], settings["AUDIT_SYSLOG_FACILITY"], settings["AUDIT_SYSLOG_SD_ID"]
    )


def disable() -> None:
    """Stop copying (tests)."""
    _copier.target = None
    _copier.failing = False
    _copier.lost = 0
    _copier.paused_until = 0.0


def queue(session: Session, entry: Mapping[str, Any]) -> None:
    """Hold an entry until its transaction commits.

    Args:
        session: The session the entry was added in.
        entry: The entry's fields and hash.
    """
    session.info.setdefault(PENDING, []).append(dict(entry))


def deliver_now(entry: Mapping[str, Any], recorder: Recorder) -> None:
    """Send an entry that is already durable (offline key event log).

    Args:
        entry: The entry's fields and hash.
        recorder: Records a syslog failure or recovery where the entry lives.
    """
    _copier.deliver([dict(entry)], recorder)


@event.listens_for(Session, "after_commit")
def _after_commit(session: Session) -> None:
    entries = session.info.pop(PENDING, None)
    if entries:
        _copier.deliver(entries, _database_recorder(session.get_bind()))


@event.listens_for(Session, "after_rollback")
def _after_rollback(session: Session) -> None:
    session.info.pop(PENDING, None)
