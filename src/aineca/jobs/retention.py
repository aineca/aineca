# SPDX-License-Identifier: GPL-3.0-or-later
"""Deleting what is kept for a time only: the messages on requests (ADR 0045).

The purge runs as one chain of jobs: each run plans the next one an hour
later, even when it fails, and Valkey names the planned run. A run that is
not the one named, such as one left from before a long stop, purges but
plans nothing. The general worker starts a chain when none is planned, so
nothing outlives its time by much more than an hour while a worker runs.
"""

from __future__ import annotations

import datetime
import logging
from typing import Final

from redis.exceptions import RedisError
from rq import Queue, get_current_job
from rq.exceptions import NoSuchJobError
from rq.job import Job, JobStatus
from sqlalchemy.orm import Session

from aineca import discussion
from aineca.db import get_engine
from aineca.jobs import DEFAULT_QUEUE, SERIALIZER, get_redis

log = logging.getLogger(__name__)

PURGE_JOB: Final = "aineca.jobs.retention.purge_messages"
EVERY: Final = datetime.timedelta(hours=1)
# The id of the planned run.
PLANNED: Final = "aineca:purge-messages-planned"


def purge_messages() -> None:
    """Delete the messages past their time, then plan the next run."""
    current = get_current_job()
    try:
        with Session(get_engine()) as session:
            deleted = discussion.purge(session)
            session.commit()
        if deleted:
            log.info("deleted %d messages on requests closed long ago", deleted)
    finally:
        if current is not None and _planned() == current.id:
            plan(EVERY)


def _planned() -> str | None:
    found = get_redis().get(PLANNED)
    return found.decode() if isinstance(found, bytes) else found


def _still_to_run(job_id: str) -> bool:
    try:
        job = Job.fetch(job_id, connection=get_redis(), serializer=SERIALIZER)
    except NoSuchJobError:
        return False
    return job.get_status(refresh=False) in {
        JobStatus.QUEUED,
        JobStatus.SCHEDULED,
        JobStatus.DEFERRED,
        JobStatus.STARTED,
    }


def start() -> None:
    """Run the purge now, unless a run is already planned."""
    try:
        waiting = _planned()
        if waiting and _still_to_run(waiting):
            return
    except RedisError:
        log.exception("cannot plan the purge of old messages")
        return
    plan(datetime.timedelta(0))


def plan(delay: datetime.timedelta) -> None:
    """Queue a run of the purge, after a while, and name it as the planned one.

    Args:
        delay: How long to wait.
    """
    queue = Queue(DEFAULT_QUEUE, connection=get_redis(), serializer=SERIALIZER)
    try:
        if delay:
            job = queue.enqueue_in(delay, PURGE_JOB, result_ttl=0, failure_ttl=86400)
        else:
            job = queue.enqueue(PURGE_JOB, result_ttl=0, failure_ttl=86400)
        get_redis().set(PLANNED, job.id)
    except RedisError:
        log.exception("cannot plan the purge of old messages")
