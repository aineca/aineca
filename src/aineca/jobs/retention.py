# SPDX-License-Identifier: GPL-3.0-or-later
"""Deleting what is kept for a time only: the messages on requests (ADR 0045).

Every general worker, in the maintenance RQ runs about every ten minutes
and when it starts, asks for the purge unless one was asked for within the
hour. A run that fails or is killed stops nothing: the next one is asked
for an hour later, give or take one maintenance, while any worker runs.
"""

from __future__ import annotations

import contextlib
import datetime
import logging
from typing import Final

from redis import Redis
from redis.exceptions import RedisError
from rq import Queue
from sqlalchemy.orm import Session

from aineca import discussion
from aineca.db import get_engine
from aineca.jobs import DEFAULT_QUEUE, SERIALIZER

log = logging.getLogger(__name__)

PURGE_JOB: Final = "aineca.jobs.retention.purge_messages"
EVERY: Final = datetime.timedelta(hours=1)
# Set when a run is asked for, for an hour: workers ask for none meanwhile.
ASKED: Final = "aineca:purge-messages-asked"


def purge_messages() -> None:
    """Delete the messages past their time."""
    with Session(get_engine()) as session:
        deleted = discussion.purge(session)
        session.commit()
    if deleted:
        log.info("deleted %d messages on requests closed long ago", deleted)


def ask(connection: Redis) -> bool:
    """Queue a run of the purge, unless one was asked for within the hour.

    Args:
        connection: Valkey.

    Returns:
        Whether a run was queued.
    """
    try:
        if not connection.set(ASKED, "1", nx=True, ex=int(EVERY.total_seconds())):
            return False
    except RedisError:
        log.exception("cannot ask for the purge of old messages")
        return False
    try:
        Queue(DEFAULT_QUEUE, connection=connection, serializer=SERIALIZER).enqueue(
            PURGE_JOB, result_ttl=0, failure_ttl=86400
        )
    except RedisError:
        log.exception("cannot ask for the purge of old messages")
        # Otherwise asked again within the hour.
        with contextlib.suppress(RedisError):
            connection.delete(ASKED)
        return False
    return True
