# SPDX-License-Identifier: GPL-3.0-or-later
"""What a worker accepts from Valkey, and whether Valkey is closed to others.

Whoever can write to Valkey can put a job in a queue. A worker therefore runs
only the functions on its allow-list, and refuses a job that asks RQ for
anything more: a callback, a webhook, a dependency or a repetition. RQ would
import and call those outside the job itself, even for a job refused.

The workers also refuse to start while Valkey lets anyone in: no password,
and a network port or a socket that every local account can open.
"""

from __future__ import annotations

import logging
import stat
from pathlib import Path
from typing import Any, ClassVar

from redis import Redis
from redis.connection import ConnectionPool, UnixDomainSocketConnection, parse_url
from redis.exceptions import AuthenticationError, ResponseError
from rq.job import Job

from aineca.inputs import visible

log = logging.getLogger("aineca.jobs")

# How long the check waits for Valkey, in seconds.
PROBE_TIMEOUT = 5.0


class RefusedJobError(PermissionError):
    """Raised instead of running a job that the worker does not accept."""


class GuardedJob(Job):
    """A job that runs only one of the worker's functions, and nothing else.

    Subclasses set :attr:`allowed`. Callbacks and webhooks are never looked
    up, whatever the job data says, so that refusing a job calls nothing.
    """

    allowed: ClassVar[frozenset[str]] = frozenset()

    def refusal(self) -> str | None:
        """Why this job may not run, if it may not.

        Returns:
            A short reason, or None when the job is acceptable.
        """
        checks = (
            (self.func_name not in self.allowed, "its function is not on the allow-list"),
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


def _open_to_others(path: str) -> bool:
    """Whether every local account may connect to a Unix socket.

    Args:
        path: The socket.

    Returns:
        True if the socket is writable by others and its directories let
        them through.
    """
    socket = Path(path)
    if not socket.stat().st_mode & stat.S_IWOTH:
        return False
    return all(parent.stat().st_mode & stat.S_IXOTH for parent in socket.resolve().parents)


def _port(client: Redis) -> str:
    """The network port Valkey listens on, ``0`` for none.

    Args:
        client: A connection without credentials.

    Returns:
        The port, or ``unknown`` when Valkey will not say.
    """
    try:
        answer = client.config_get("port")
    except ResponseError:
        return "unknown"
    return str(answer.get("port", "unknown"))


def check_closed(url: str) -> None:
    """Refuse a Valkey that runs commands without a password for anyone.

    A connection without credentials is tried. If Valkey answers it, it is
    open, unless the URL is a Unix socket that other accounts cannot open and
    Valkey listens on no network port (``port 0``).

    Args:
        url: The ``redis_url`` setting.

    Raises:
        ValkeyOpenError: If Valkey is open.
        redis.exceptions.RedisError: If Valkey cannot be reached at all.
    """
    options = parse_url(url)  # type: ignore[no-untyped-call]
    options.pop("username", None)
    options.pop("password", None)
    options.update(socket_timeout=PROBE_TIMEOUT, socket_connect_timeout=PROBE_TIMEOUT)
    unix = options.get("connection_class") is UnixDomainSocketConnection
    socket_path = options.get("path") if unix else None
    pool = ConnectionPool(**options)
    try:
        client = Redis(connection_pool=pool)
        try:
            client.ping()
        except AuthenticationError:
            return
        except ResponseError as exc:
            if "NOAUTH" in str(exc) or "NOPERM" in str(exc):
                return
            raise
        where = "network port"
        if socket_path is not None:
            # Anyone may come in on the socket: no port may be open, and the
            # socket must keep other accounts out.
            port = _port(client)
            if port == "0" and not _open_to_others(socket_path):
                return
            if port == "0":
                where = f"socket {socket_path}"
    finally:
        pool.disconnect()
    raise ValkeyOpenError(
        f"Valkey runs commands for anyone who reaches its {where}, without a password: "
        "anyone who can write to it can run code as AINECA. Give Valkey a password "
        "(requirepass, and redis_url_file holding redis://:<password>@host:port/0), "
        "or only a Unix socket that Valkey's group alone can open (port 0, "
        "unixsocketperm 770, aineca and aineca-signer in that group). "
        "See the administration help."
    )
