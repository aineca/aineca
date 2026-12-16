# SPDX-License-Identifier: GPL-3.0-or-later
"""Outgoing e-mail, in plain text, over an authenticated TLS connection.

Only the job worker sends: the web tier queues the number of a database row,
never an address or a link (ADR 0005, ADR 0031).

The server comes from the configuration file or, if that names none, from the
administrators' settings. Its password only ever comes from the file, which
also names the server that may receive it (ADR 0034).
"""

from __future__ import annotations

import errno
import ipaddress
import re
import smtplib
import socket
import ssl
import urllib.parse
from dataclasses import asdict, dataclass
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
from typing import Final

from flask import current_app
from rq.timeouts import JobTimeoutException
from sqlalchemy.orm import Session

from aineca import settings
from aineca.config import LOCAL_HOSTS, SMTP_SECURITY

TIMEOUT: Final = 20
MAX_ADDRESS: Final = 200
_LOCAL: Final = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*")
_LABEL: Final = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


MAX_HOST: Final = 253
MAX_USERNAME: Final = 200
MAX_NAME: Final = 100
MAX_SENDER: Final = 400  # a name and an address
MAX_REPLY: Final = 500
_SENDER: Final = re.compile(r'(?:"?(?P<name>[^"<>\\]*?)"?\s*<(?P<inner>[^<>]+)>|(?P<bare>[^<>]+))')


class MailNotConfiguredError(OSError):
    """Raised when the process that sends has no mail settings."""


class MailSettingError(ValueError):
    """Raised when administrators ask for mail settings that cannot be used.

    Attributes:
        code: What is wrong: ``file``, ``host``, ``port``, ``security``,
            ``relay``, ``relay-login``, ``username``, ``password`` or ``sender``.
    """

    def __init__(self, code: str, message: str) -> None:
        """Remember what is wrong.

        Args:
            code: The reason, for the pages to translate.
            message: The reason in English.
        """
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Server:
    """An SMTP server and how to use it, without its password."""

    host: str
    port: int
    security: str
    username: str
    sender: str


def from_file() -> Server | None:
    """The server that the configuration file or the environment names.

    Returns:
        The server, or None if administrators choose it from the web pages.
    """
    config = current_app.config
    if not config["SMTP_HOST"]:
        return None
    return Server(
        host=config["SMTP_HOST"],
        port=config["SMTP_PORT"],
        security=config["SMTP_SECURITY"],
        username=config["SMTP_USERNAME"],
        sender=config["MAIL_FROM"],
    )


def server(session: Session) -> Server | None:
    """The server to send through: the file's, or the administrators'.

    Args:
        session: The database session.

    Returns:
        The server, or None if there is none.
    """
    found = from_file()
    if found is None and (stored := settings.get(session, settings.MAIL_SERVER)):
        found = Server(**stored)
    return found


def password_for(host: str) -> str:
    """The password, if this server may receive it.

    Args:
        host: The server's name.

    Returns:
        The password from the configuration file, or an empty string if there is
        none or the file keeps it for another server.
    """
    config = current_app.config
    allowed = config["SMTP_HOST"] or config["SMTP_PASSWORD_HOST"]
    return str(config["SMTP_PASSWORD"]) if host.lower() == allowed.lower() else ""


def ready(session: Session) -> bool:
    """Whether AINECA can send messages.

    Args:
        session: The database session.

    Returns:
        True if the public address, the SMTP server and the sender are set, and
        the password too if the server needs one.
    """
    found = server(session)
    return bool(
        current_app.config["PUBLIC_URL"]
        and found
        and found.sender
        and (not found.username or password_for(found.host))
    )


def _host(typed: str) -> str:
    host = typed.strip().lower()
    try:
        return str(ipaddress.IPv4Address(host) if ":" not in host else ipaddress.IPv6Address(host))
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode()
    except UnicodeError:
        host = ""
    if len(host) > MAX_HOST or not all(_LABEL.fullmatch(label) for label in host.split(".")):
        raise MailSettingError("host", "the server must be a host name or an IP address")
    return host


def _sender(typed: str) -> str:
    found = _SENDER.fullmatch(typed.strip())
    name = (found["name"] or "").strip() if found else ""
    address = normalise(found["inner"] or found["bare"]) if found else None
    if address is None or not name.isprintable() or len(name) > MAX_NAME:
        raise MailSettingError(
            "sender", "the sender must be an address, such as AINECA <pki@example.org>"
        )
    return str(Address(name, addr_spec=address))


def check(*, host: str, port: int, security: str, username: str, sender: str) -> Server:
    """Check the settings that an administrator typed.

    The rules are those of the configuration file (:mod:`aineca.config`).

    Args:
        host: The server's name or IP address.
        port: Its port.
        security: One of :data:`aineca.config.SMTP_SECURITY`.
        username: The login, or an empty string.
        sender: The sender, as ``Name <address>`` or an address alone.

    Returns:
        The server, its values written in one way.

    Raises:
        MailSettingError: If they cannot be used.
    """
    name, login = _host(host), username.strip()
    if not 0 < port < 65536:  # noqa: PLR2004
        raise MailSettingError("port", "the port must be between 1 and 65535")
    if security not in SMTP_SECURITY:
        raise MailSettingError("security", f"security must be one of {', '.join(SMTP_SECURITY)}")
    # Messages carry one-time links: they never cross a network in clear text.
    if security == "none" and name not in LOCAL_HOSTS:
        raise MailSettingError("relay", "security can only be none for a relay on this machine")
    if security == "none" and login:
        raise MailSettingError("relay-login", "a user name needs starttls or tls")
    if not login.isascii() or not login.isprintable() or len(login) > MAX_USERNAME:
        raise MailSettingError("username", "the user name must be printable ASCII")
    if login and not password_for(name):
        raise MailSettingError(
            "password",
            "the configuration file holds no password for this server: set "
            "smtp_password_file and smtp_password_host",
        )
    return Server(name, port, security, login, _sender(sender))


def configure(session: Session, *, actor: str, value: Server | None) -> None:
    """Change the administrators' mail settings; the caller commits.

    Args:
        session: The database session.
        actor: Who changes them.
        value: The server, from :func:`check`, or None to stop sending.

    Raises:
        MailSettingError: If the configuration file names the server.
    """
    if from_file() is not None:
        raise MailSettingError("file", "the configuration file sets the mail server")
    if value == server(session):
        return
    settings.change(
        session,
        actor=actor,
        key=settings.MAIL_SERVER,
        value=asdict(value) if value else None,
    )
    # How the last messages went says nothing about the new server.
    settings.put(session, settings.MAIL_STATUS, None)
    settings.put(session, settings.MAIL_TRIAL, None)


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


def send(through: Server | None, to: str, subject: str, body: str) -> None:
    """Send a message now; only the job worker calls this.

    Args:
        through: The server, from :func:`server`.
        to: The recipient, from :func:`normalise`.
        subject: The subject.
        body: The text.

    Raises:
        OSError: If the server cannot be reached or refuses the message
            (``smtplib.SMTPException`` is one), or if this process has no mail
            settings (:class:`MailNotConfiguredError`).
    """
    public_url = current_app.config["PUBLIC_URL"]
    if through is None or not public_url:
        raise MailNotConfiguredError("the mail server or public_url is not set")
    password = password_for(through.host) if through.username else ""
    if through.username and not password:
        raise MailNotConfiguredError("no password for this mail server")
    message = EmailMessage()
    message["From"] = through.sender
    message["To"] = to
    message["Subject"] = subject
    message["Date"] = formatdate()
    domain = parseaddr(through.sender)[1].rpartition("@")[2]
    message["Message-ID"] = make_msgid(domain=domain)
    # No out-of-office answers, please (RFC 3834).
    message["Auto-Submitted"] = "auto-generated"
    message.set_content(body)
    name = urllib.parse.urlsplit(public_url).hostname
    host, port = through.host, through.port
    context = ssl.create_default_context()
    client: smtplib.SMTP
    if through.security == "tls":
        client = smtplib.SMTP_SSL(host, port, local_hostname=name, timeout=TIMEOUT, context=context)
    else:
        client = smtplib.SMTP(host, port, local_hostname=name, timeout=TIMEOUT)
    with client:
        if through.security == "starttls":
            client.starttls(context=context)
        if through.username:
            client.login(through.username, password)
        client.send_message(message)


def diagnose(error: Exception) -> tuple[str, str, str]:
    """Find out why :func:`send` failed.

    Args:
        error: What it raised.

    Returns:
        A code that the pages explain, a detail without any address, and the
        server's own words, which can quote addresses.
    """
    code, detail, words = "", type(error).__name__, ""
    text = str(error)
    if isinstance(error, MailNotConfiguredError):
        code = "config"
    elif isinstance(error, ssl.SSLCertVerificationError):
        code, detail = "certificate", error.verify_message.rstrip(".")
    elif isinstance(error, TimeoutError | JobTimeoutException) or "timed out" in text:
        code = "timeout"
    elif isinstance(error, ssl.SSLError):
        code = "tls"
    elif isinstance(error, socket.gaierror):
        code = "name"
    elif isinstance(error, ConnectionRefusedError):
        code = "refused"
    elif isinstance(error, smtplib.SMTPException):
        code, reply = _smtp_failure(error)
        if reply:
            detail = str(reply[0])
            words = f"{reply[0]} {reply[1].decode('utf-8', 'replace')}"[:MAX_REPLY]
    elif isinstance(error, ConnectionError):
        code = "closed"
    elif error.args and error.args[0] in {errno.ENETUNREACH, errno.EHOSTUNREACH}:
        code = "unreachable"
    return code, detail, words or detail


def _smtp_failure(error: smtplib.SMTPException) -> tuple[str, tuple[int, bytes] | None]:
    """The code of an SMTP error, and the server's reply if there is one."""
    if isinstance(error, smtplib.SMTPRecipientsRefused):
        return "recipient", next(iter(error.recipients.values()), None)
    if isinstance(error, smtplib.SMTPResponseException):
        kinds = {smtplib.SMTPAuthenticationError: "login", smtplib.SMTPSenderRefused: "sender"}
        reply = error.smtp_error
        raw = reply if isinstance(reply, bytes) else str(reply).encode()
        return kinds.get(type(error), "reply"), (error.smtp_code, raw)
    if isinstance(error, smtplib.SMTPServerDisconnected):
        return "closed", None
    if isinstance(error, smtplib.SMTPNotSupportedError):
        return "starttls" if "STARTTLS" in str(error) else "no-login", None
    return "", None
