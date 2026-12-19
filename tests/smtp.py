# SPDX-License-Identifier: GPL-3.0-or-later
"""A mail server for tests, which keeps what it receives."""

from __future__ import annotations

import base64
import email
import email.policy
import re
import socketserver
import ssl
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import cast

from flask import Flask
from rq import Worker

from aineca.jobs import DEFAULT_QUEUE, SERIALIZER, get_queue, get_redis
from aineca.jobs.worker import build
from tests.workers import QuickWorker


@dataclass
class Mailbox:
    """What the server received."""

    port: int = 0
    messages: list[EmailMessage] = field(default_factory=list)
    # The user names and passwords received.
    logins: list[tuple[str, str]] = field(default_factory=list)
    # The answer to RCPT TO, to refuse recipients.
    recipient_answer: str = "250 ok"

    def last(self) -> tuple[str, str, str]:
        """The last message's recipient, subject and text."""
        message = self.messages[-1]
        return str(message["To"]), str(message["Subject"]), message.get_content()

    def link(self) -> str:
        """The path of the link in the last message."""
        found = re.search(r"^https?://[^/\s]+(/\S+)\r?$", self.last()[2], re.MULTILINE)
        assert found is not None, self.last()[2]
        return found.group(1)


class _Handler(socketserver.StreamRequestHandler):
    def _say(self, line: str) -> None:
        self.wfile.write(f"{line}\r\n".encode())

    def handle(self) -> None:
        mailbox: Mailbox = self.server.mailbox  # type: ignore[attr-defined]
        self._say("220 test")
        while line := self.rfile.readline():
            verb = line.decode().split()[0].upper() if line.split() else ""
            if verb == "DATA":
                self._say("354 go on")
                lines: list[bytes] = []
                while (data := self.rfile.readline()) not in {b".\r\n", b""}:
                    lines.append(data.removeprefix(b"."))
                message = email.message_from_bytes(b"".join(lines), policy=email.policy.default)
                mailbox.messages.append(cast("EmailMessage", message))
                self._say("250 kept")
            elif verb == "EHLO":
                self._say("250-test")
                self._say("250 AUTH PLAIN")
            elif verb == "AUTH":
                _, user, password = base64.b64decode(line.split()[2]).decode().split("\0")
                mailbox.logins.append((user, password))
                self._say("235 welcome")
            elif verb == "RCPT":
                self._say(mailbox.recipient_answer)
            elif verb == "QUIT":
                self._say("221 bye")
                return
            else:
                self._say("250 ok")


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, mailbox: Mailbox, context: ssl.SSLContext | None) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.mailbox = mailbox
        if context is not None:
            self.socket = context.wrap_socket(
                self.socket, server_side=True, do_handshake_on_connect=False
            )

    def handle_error(self, request: object, client_address: object) -> None:
        """Say nothing when a client breaks off, as the TLS test does."""


@contextmanager
def mail_server(context: ssl.SSLContext | None = None) -> Iterator[Mailbox]:
    """Run the server; with a context, it speaks TLS from the start."""
    mailbox = Mailbox()
    with _Server(mailbox, context) as server:
        mailbox.port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield mailbox
        server.shutdown()


def use(app: Flask, mailbox: Mailbox) -> None:
    """Have the application send through this server."""
    app.config.update(
        SMTP_HOST="127.0.0.1",
        SMTP_PORT=mailbox.port,
        SMTP_SECURITY="none",
        MAIL_FROM="AINECA <pki@example.org>",
    )
    app.config["PUBLIC_URL"] = app.config["PUBLIC_URL"] or "https://pki.example.org"
    start_worker(app)


def start_worker(app: Flask) -> None:
    """Have a job worker known to run; :func:`run_jobs` does its work."""
    with app.app_context():
        QuickWorker([DEFAULT_QUEUE], connection=get_redis(), serializer=SERIALIZER).register_birth()


def stop_workers(app: Flask) -> None:
    """Have no job worker known to run."""
    with app.app_context():
        for worker in Worker.all(queue=get_queue(), serializer=SERIALIZER):
            worker.register_death()


def run_jobs(app: Flask) -> None:
    """Run the queued jobs here, as aineca-worker does."""
    with app.app_context():
        # With the allow-list of aineca-worker, so that a job it would refuse fails here.
        build(get_redis(), QuickWorker).work(burst=True)
