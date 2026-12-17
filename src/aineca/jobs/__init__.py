# SPDX-License-Identifier: GPL-3.0-or-later
"""Background jobs on RQ and Valkey.

Web workers only enqueue jobs. Signing jobs go to the signer's own queue
(see :mod:`aineca.signer`); everything else goes to :data:`DEFAULT_QUEUE`.
"""

from __future__ import annotations

from typing import Final

from flask import current_app
from redis import Redis
from redis.exceptions import RedisError
from rq import Queue, Worker
from rq.serializers import JSONSerializer

from aineca.jobs.guard import GuardedJob

DEFAULT_QUEUE = "default"
EXTENSION = "aineca.redis"
# JSON, not RQ's default pickle, so that reading job data runs no code. It does
# not stop a job from naming any function: the workers' allow-lists do.
SERIALIZER = JSONSerializer
# What the general worker runs. Signing jobs are the signer's (aineca.signer).
DEFAULT_FUNCTIONS: Final[frozenset[str]] = frozenset(
    {
        "aineca.jobs.demo.demo_progress",
        "aineca.jobs.mail.deliver",
        "aineca.jobs.mail.notice",
        "aineca.jobs.mail.trial",
    }
)


class WorkerJob(GuardedJob):
    """A job of the general worker: one of :data:`DEFAULT_FUNCTIONS` only."""

    allowed = DEFAULT_FUNCTIONS


def get_redis() -> Redis:
    """Return the current application's Valkey connection.

    Returns:
        A client created once per application.
    """
    client: Redis | None = current_app.extensions.get(EXTENSION)
    if client is None:
        client = Redis.from_url(current_app.config["REDIS_URL"])
        current_app.extensions[EXTENSION] = client
    return client


def get_queue(name: str = DEFAULT_QUEUE) -> Queue:
    """Return a job queue.

    Args:
        name: The queue name.

    Returns:
        The queue, bound to the application's Valkey connection.
    """
    return Queue(name, connection=get_redis(), serializer=SERIALIZER)


def worker_running() -> bool:
    """Whether a job worker is there to run what is queued.

    Returns:
        True if one is registered and sent a sign of life in the last minutes.

    Raises:
        redis.exceptions.RedisError: If Valkey is out of reach.
    """
    return bool(Worker.all(queue=get_queue(), serializer=SERIALIZER))


def worker_state() -> str:
    """The job worker's state, for the settings.

    Returns:
        ``running``, ``stopped``, or ``unknown`` if Valkey is out of reach.
    """
    try:
        return "running" if worker_running() else "stopped"
    except RedisError:
        current_app.logger.warning("the job queue is out of reach", exc_info=True)
        return "unknown"


def check() -> bool:
    """Tell whether Valkey answers.

    Returns:
        ``True`` if ``PING`` succeeds.
    """
    try:
        return bool(get_redis().ping())
    except Exception:  # any failure means "not healthy"
        current_app.logger.warning("queue health check failed", exc_info=True)
        return False
