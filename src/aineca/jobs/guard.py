# SPDX-License-Identifier: GPL-3.0-or-later
"""What a worker accepts from Valkey, and whether Valkey is closed to others.

Whoever can write to Valkey can put a job in a queue. A worker therefore runs
only the functions on its allow-list, with the arguments each one takes, and
refuses a job that asks RQ for anything more: a callback, a webhook, a
dependency or a repetition. RQ would import and call those outside the job
itself, even for a job refused.

The workers also refuse to start while Valkey lets anyone in: no password,
and a network port or a socket that every local account can open.
"""

from __future__ import annotations

import logging
import secrets
import stat
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any, ClassVar

from redis import Redis
from redis.connection import ConnectionPool, UnixDomainSocketConnection, parse_url
from redis.exceptions import (
    AuthenticationError,
    NoPermissionError,
    RedisError,
    ResponseError,
)
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError
from rq.job import Job

from aineca.inputs import is_line, visible

log = logging.getLogger("aineca.jobs")

# How long the check waits for Valkey, in seconds.
PROBE_TIMEOUT = 5.0


class RefusedJobError(PermissionError):
    """Raised instead of running a job that the worker does not accept."""


# What a job's argument may be: a record's number, or a short identifier.
NUMBER_LIMIT = 2**63 - 1
TEXT_LIMIT = 64

Arguments = tuple[type, ...]


def allow_list(functions: Mapping[str, Arguments]) -> Mapping[str, Arguments]:
    """Freeze an allow-list: each function, with the types of its arguments.

    Args:
        functions: Each function's dotted name, with the type of each of its
            positional arguments in order: ``int``, ``float`` or ``str``.

    Returns:
        A read-only copy.
    """
    return MappingProxyType(dict(functions))


def _argument_fits(value: object, kind: type) -> bool:
    if kind is int:
        return type(value) is int and 0 <= value <= NUMBER_LIMIT
    if kind is float:
        return type(value) in (int, float) and 0 <= value <= NUMBER_LIMIT  # type: ignore[operator]
    if kind is str:
        return isinstance(value, str) and len(value) <= TEXT_LIMIT and is_line(value)
    return False


class GuardedJob(Job):
    """A job that runs only one of the worker's functions, and nothing else.

    Subclasses set :attr:`allowed`. Callbacks and webhooks are never looked
    up, whatever the job data says, so that refusing a job calls nothing.
    """

    allowed: ClassVar[Mapping[str, Arguments]] = allow_list({})

    def _arguments_refused(self) -> bool:
        """Whether the arguments differ from what the function takes.

        The job data is JSON: reading it imports nothing.
        """
        shape = self.allowed[str(self.func_name)]
        if self.instance is not None or self.kwargs or not isinstance(self.args, list | tuple):
            return True
        return len(self.args) != len(shape) or not all(
            _argument_fits(value, kind) for value, kind in zip(self.args, shape, strict=True)
        )

    def refusal(self) -> str | None:
        """Why this job may not run, if it may not.

        Returns:
            A short reason, or None when the job is acceptable.
        """
        if not isinstance(self.func_name, str) or self.func_name not in self.allowed:
            return "its function is not on the allow-list"
        checks = (
            (self._arguments_refused(), "its arguments are not those its function takes"),
            (
                bool(
                    self._success_callback_name
                    or self._failure_callback_name
                    or self._stopped_callback_name
                ),
                "it asks for a callback",
            ),
            (bool(self.webhooks), "it asks for a webhook"),
            (bool(self._dependency_ids), "it depends on another job"),
            (bool(self.repeats_left), "it asks to be repeated"),
        )
        return next((reason for refused, reason in checks if refused), None)

    @property
    def success_callback(self) -> None:
        """Never one: a callback named in Valkey is not imported."""
        return None

    @property
    def failure_callback(self) -> None:
        """Never one: a callback named in Valkey is not imported."""
        return None

    @property
    def stopped_callback(self) -> None:
        """Never one: a callback named in Valkey is not imported."""
        return None

    def send_webhooks(self, *_args: Any, **_kwargs: Any) -> None:
        """Send nothing: a webhook named in Valkey is never called."""

    def perform(self) -> Any:
        """Run the job's function, after checking the job is acceptable.

        The check reads the job data only, before anything is imported.

        Returns:
            The function's return value.

        Raises:
            RefusedJobError: If the job is not acceptable.
        """
        reason = self.refusal()
        if reason is not None:
            log.error(
                "refusing job %s (%s): %s",
                visible(str(self.id)),
                visible(str(self.func_name)),
                reason,
            )
            raise RefusedJobError(f"job refused: {reason}")
        return super().perform()


class ValkeyOpenError(RuntimeError):
    """Raised when Valkey runs commands for anyone who reaches it."""


class ValkeyUnreachableError(RedisError):
    """Raised when Valkey cannot be reached at all."""


# A key in RQ's own namespace: what matters is whether a stranger may write there.
PROBE_KEY = "rq:aineca:probe"


def _open_to_others(path: str) -> bool:
    """Whether every local account may connect to a Unix socket.

    Args:
        path: The socket.

    Returns:
        True if the socket is writable by others and its directories let
        them through. POSIX ACLs are not read: the help says not to use them.

    Raises:
        OSError: If the socket or a directory above it cannot be read.
    """
    socket = Path(path)
    if not socket.stat().st_mode & stat.S_IWOTH:
        return False
    return all(parent.stat().st_mode & stat.S_IXOTH for parent in socket.resolve().parents)


def _listeners(client: Redis) -> str | None:
    """The network ports Valkey listens on, plain and TLS.

    Args:
        client: A connection without credentials.

    Returns:
        ``None`` when it listens on none, the ports otherwise, or ``unknown``
        when Valkey will not say (CONFIG refused or renamed).
    """
    try:
        answer = client.config_get("port") | client.config_get("tls-port")
    except ResponseError:
        return "unknown"
    ports = [str(answer.get(name, "unknown")) for name in ("port", "tls-port")]
    if ports == ["0", "0"]:
        return None
    return "unknown" if "unknown" in ports else " and ".join(p for p in ports if p != "0")


def _writes_for_anyone(client: Redis) -> bool:
    """Whether Valkey takes a write without a password.

    Args:
        client: A connection without credentials.

    Returns:
        True when the write went through.
    """
    try:
        client.set(PROBE_KEY, "1", px=1000)
    except (AuthenticationError, NoPermissionError):
        return False
    except ResponseError as exc:
        if "NOAUTH" in str(exc) or "NOPERM" in str(exc):
            return False
        raise
    return True


def _accepts_any_password(client: Redis, username: str) -> bool:
    """Whether a named account lets in any password (an ACL user with nopass).

    Args:
        client: A connection without credentials.
        username: The account of ``redis_url``.

    Returns:
        True when a random password was accepted.
    """
    try:
        client.auth(secrets.token_urlsafe(32), username)
    except (AuthenticationError, NoPermissionError, ResponseError):
        return False
    return True


def check_closed(url: str) -> None:
    """Refuse a Valkey that runs commands without a password for anyone.

    A write without credentials is tried. If Valkey takes it, it is open,
    unless the URL is a Unix socket that other accounts cannot open and Valkey
    listens on no network port, plain or TLS. An account of ``redis_url``
    that takes any password is open too.

    Args:
        url: The ``redis_url`` setting.

    Raises:
        ValkeyOpenError: If Valkey is open.
        ValkeyUnreachableError: If Valkey cannot be reached, or its socket
            cannot be looked at.
    """
    options = parse_url(url)  # type: ignore[no-untyped-call]
    username = options.pop("username", None)
    options.pop("password", None)
    options.update(socket_timeout=PROBE_TIMEOUT, socket_connect_timeout=PROBE_TIMEOUT)
    unix = options.get("connection_class") is UnixDomainSocketConnection
    socket_path = options.get("path") if unix else None
    pool = ConnectionPool(**options)
    where: str | None = None
    try:
        client = Redis(connection_pool=pool)
        if username and username != "default" and _accepts_any_password(client, username):
            where = f"account {visible(username)}, whatever its password"
        elif _writes_for_anyone(client):
            where = _where_open(client, socket_path)
    except (RedisConnectionError, RedisTimeoutError, OSError) as exc:
        # OSError: the socket went away between the write and its stat().
        raise ValkeyUnreachableError(str(exc)) from exc
    finally:
        pool.disconnect()
    if where is None:
        return
    raise ValkeyOpenError(
        f"Valkey runs commands for anyone who reaches its {where}, without a password: "
        "anyone who can write to it can run code as AINECA. Give Valkey a password "
        "(requirepass, and redis_url_file holding redis://:<password>@host:port/0), "
        "or only a Unix socket that Valkey's group alone can open (port 0, tls-port 0, "
        "unixsocketperm 770, aineca and aineca-signer in that group). "
        "See the administration help."
    )


def _where_open(client: Redis, socket_path: str | None) -> str | None:
    """Where strangers come in, once Valkey took a write without a password.

    Args:
        client: A connection without credentials.
        socket_path: The Unix socket of ``redis_url``, if it is one.

    Returns:
        A description of the way in, or None when only Valkey's group may
        open the socket and no network port is open.
    """
    if socket_path is None:
        return "network port"
    # Anyone may come in on the socket: no port may be open, and the socket
    # must keep other accounts out.
    ports = _listeners(client)
    if ports == "unknown":
        return (
            "network ports, which it will not list (CONFIG refused): AINECA cannot tell "
            "whether one is open"
        )
    if ports is not None:
        return f"network port {ports}"
    if _open_to_others(socket_path):
        return f"socket {socket_path}"
    return None
