# SPDX-License-Identifier: GPL-3.0-or-later
"""Background jobs on RQ and Valkey.

Web workers only enqueue jobs. Signing jobs go to the signer's own queue
(see :mod:`aineca.signer`); everything else goes to :data:`DEFAULT_QUEUE`.
"""

from __future__ import annotations

from flask import current_app
from redis import Redis
from rq import Queue
from rq.serializers import JSONSerializer

DEFAULT_QUEUE = "default"
EXTENSION = "aineca.redis"
# JSON, not RQ's default pickle: unpickling job data from Valkey would let anyone
# who can write to Valkey run code in the workers.
SERIALIZER = JSONSerializer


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
