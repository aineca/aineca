# SPDX-License-Identifier: GPL-3.0-or-later
"""Deleting what is kept for a time only: the messages on requests (ADR 0045).

The general worker asks for the job when it starts, unless a run is already
planned; each run plans the next one an hour later. Nothing outlives its time
by much more than an hour while a worker runs.
"""

from __future__ import annotations

import datetime
import logging
from typing import Final

from redis.exceptions import RedisError
from rq import Queue
from sqlalchemy.orm import Session

from aineca import discussion
from aineca.db import get_engine
from aineca.jobs import DEFAULT_QUEUE, SERIALIZER, get_redis

log = logging.getLogger(__name__)

PURGE_JOB: Final = "aineca.jobs.retention.purge_messages"
EVERY: Final = datetime.timedelta(hours=1)
# Set while a run is planned, a little longer than the wait: workers starting
# meanwhile plan nothing more.
PLANNED: Final = "aineca:purge-messages-planned"


def purge_messages() -> None:
    """Delete the messages past their time, then plan the next run."""
    with Session(get_engine()) as session:
        deleted = discussion.purge(session)
        session.commit()
    if deleted:
        log.info("deleted %d messages on requests closed long ago", deleted)
    plan(EVERY)


def start() -> None:
    """Run the purge now, unless a run is already planned."""
    try:
        if get_redis().exists(PLANNED):
            return
    except RedisError:
        log.exception("cannot plan the purge of old messages")
        return
    plan(datetime.timedelta(0))


def plan(delay: datetime.timedelta) -> None:
    """Queue a run of the purge, after a while.

    Args:
        delay: How long to wait.
    """
    queue = Queue(DEFAULT_QUEUE, connection=get_redis(), serializer=SERIALIZER)
    try:
        get_redis().set(PLANNED, "1", ex=delay + datetime.timedelta(minutes=10))
        if delay:
            queue.enqueue_in(delay, PURGE_JOB, result_ttl=0, failure_ttl=86400)
        else:
            queue.enqueue(PURGE_JOB, result_ttl=0, failure_ttl=86400)
    except RedisError:
        log.exception("cannot plan the purge of old messages")
