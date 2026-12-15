# SPDX-License-Identifier: GPL-3.0-or-later
"""Outgoing e-mail, in plain text, over an authenticated TLS connection.

Only the job worker sends: the web tier queues the number of a database row,
never an address or a link (ADR 0005, ADR 0031).
"""

from __future__ import annotations

import re
import smtplib
import ssl
import urllib.parse
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
from typing import Final

from flask import current_app

TIMEOUT: Final = 20
MAX_ADDRESS: Final = 200
_LOCAL: Final = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*")
_LABEL: Final = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class MailNotConfiguredError(OSError):
    """Raised when the process that sends has no mail settings."""


def ready() -> bool:
    """Whether the configuration lets AINECA send messages.

    Returns:
        True if the SMTP server, the sender and the public address are set.
    """
    return all(current_app.config[key] for key in ("SMTP_HOST", "MAIL_FROM", "PUBLIC_URL"))


def normalise(address: str) -> str | None:
    """Check an e-mail address and write it in one way.

    Args:
        address: What was typed.

    Returns:
        The address in lower case, with an international domain in its ASCII
        form, or None if it is not one that AINECA can write to.
    """
    local, at, domain = address.strip().rpartition("@")
    try:
        domain = domain.encode("idna").decode().lower()
    except UnicodeError:
        return None
    labels = domain.split(".")
    if (
        not at
        or not _LOCAL.fullmatch(local)
        or len(local) > 64  # noqa: PLR2004 (RFC 5321)
        or len(labels) < 2  # noqa: PLR2004
        or not all(_LABEL.fullmatch(label) for label in labels)
    ):
        return None
    found = f"{local.lower()}@{domain}"
    return found if len(found) <= MAX_ADDRESS else None


def send(to: str, subject: str, body: str) -> None:
    """Send a message now; only the job worker calls this.

    Args:
        to: The recipient, from :func:`normalise`.
        subject: The subject.
        body: The text.

    Raises:
        OSError: If the server cannot be reached or refuses the message
            (``smtplib.SMTPException`` is one), or if this process has no mail
            settings (:class:`MailNotConfiguredError`).
    """
    if not ready():
        raise MailNotConfiguredError("smtp_host, mail_from or public_url is not set")
    config = current_app.config
    message = EmailMessage()
    message["From"] = config["MAIL_FROM"]
    message["To"] = to
    message["Subject"] = subject
    message["Date"] = formatdate()
    domain = parseaddr(config["MAIL_FROM"])[1].rpartition("@")[2]
    message["Message-ID"] = make_msgid(domain=domain)
    # No out-of-office answers, please (RFC 3834).
    message["Auto-Submitted"] = "auto-generated"
    message.set_content(body)
    name = urllib.parse.urlsplit(config["PUBLIC_URL"]).hostname
    host, port = config["SMTP_HOST"], config["SMTP_PORT"]
    context = ssl.create_default_context()
    client: smtplib.SMTP
    if config["SMTP_SECURITY"] == "tls":
        client = smtplib.SMTP_SSL(host, port, local_hostname=name, timeout=TIMEOUT, context=context)
    else:
        client = smtplib.SMTP(host, port, local_hostname=name, timeout=TIMEOUT)
    with client:
        if config["SMTP_SECURITY"] == "starttls":
            client.starttls(context=context)
        if config["SMTP_USERNAME"]:
            client.login(config["SMTP_USERNAME"], config["SMTP_PASSWORD"])
        client.send_message(message)
