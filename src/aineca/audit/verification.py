# SPDX-License-Identifier: GPL-3.0-or-later
"""Verifying the whole audit chain in the job worker, one verification at a time.

A verification reads every entry: on a long chain it takes longer than a web
request may last. The web tier and the API ask for one, and show it once the
job worker has run it. What it found is kept in the database.
"""

from __future__ import annotations

import datetime
import logging
from typing import Final

from redis.exceptions import RedisError
from rq.job import JobStatus
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aineca.audit.chain import now
from aineca.db import get_engine
from aineca.jobs import get_queue
from aineca.models.audit import AuditVerification

log = logging.getLogger("aineca.audit")

JOB: Final = "aineca.audit.verification.run"
# How long a verification may run. Past that, or once its job is no longer in
# the queue, it counts as stopped and a new one may be asked for.
RUN_LIMIT: Final = datetime.timedelta(hours=2)
# The problems kept for each verification; the others are only counted.
PROBLEMS_KEPT: Final = 100
# How long finished verifications are kept.
KEPT: Final = datetime.timedelta(days=30)
# How long a job may take to show in the queue once its verification is
# written: one asked for at the same moment must not stop it.
QUEUED_WITHIN: Final = datetime.timedelta(minutes=1)
# The states of a job that still runs, or will.
_ALIVE: Final = frozenset(
    {JobStatus.QUEUED, JobStatus.STARTED, JobStatus.SCHEDULED, JobStatus.DEFERRED}
)


def job_id(number: int) -> str:
    """The queue's name for a verification's job.

    Args:
        number: The verification's id.

    Returns:
        The job's identifier.
    """
    return f"audit-verify-{number}"


def waiting(session: Session) -> AuditVerification | None:
    """The verification that waits or runs, if any.

    Args:
        session: The database session.

    Returns:
        The verification, or None.
    """
    query = select(AuditVerification).where(AuditVerification.finished_at.is_(None))
    return session.scalars(query).first()


def _stalled(row: AuditVerification) -> bool:
    """Whether a verification will never finish: its job is gone, or ran too long.

    Raises:
        redis.exceptions.RedisError: If Valkey is out of reach.
    """
    moment = now()
    if row.started_at is not None and moment - row.started_at > RUN_LIMIT:
        return True
    try:
        job = get_queue().fetch_job(job_id(row.id))
        alive = job is not None and job.get_status(refresh=False) in _ALIVE
    except RedisError:
        raise
    except Exception:  # whatever Valkey holds that cannot be read
        log.warning("the job of audit verification %d cannot be read", row.id, exc_info=True)
        alive = False
    if alive:
        return False
    # Not in the queue yet, while whoever asked puts it there.
    return row.started_at is not None or moment - row.requested_at > QUEUED_WITHIN


def _stop(row: AuditVerification) -> None:
    row.outcome, row.finished_at = "stopped", now()


def check(session: Session, row: AuditVerification) -> AuditVerification:
    """Mark a verification stopped if it will never finish, as when it is looked at.

    Args:
        session: The database session; committed when the verification stops.
        row: The verification.

    Returns:
        The verification.
    """
    if row.finished_at is None:
        try:
            stalled = _stalled(row)
        except RedisError:
            return row  # nothing is known: it may still run
        if stalled:
            log.warning("audit verification %d stopped before its end", row.id)
            _stop(row)
            session.commit()
    return row


def request(session: Session, *, actor: str) -> AuditVerification:
    """Ask the job worker to verify the chain, or find the verification already asked for.

    Args:
        session: The database session; committed here.
        actor: Who asks.

    Returns:
        The new verification, or the one that waits or runs.

    Raises:
        redis.exceptions.RedisError: If Valkey is out of reach; nothing is
            asked for then.
    """
    found = waiting(session)
    if found is not None:
        if not _stalled(found):
            return found
        log.warning("audit verification %d stopped before its end", found.id)
        _stop(found)
    session.execute(delete(AuditVerification).where(AuditVerification.finished_at < now() - KEPT))
    row = AuditVerification(requested_by=actor, requested_at=now())
    session.add(row)
    try:
        session.commit()
    except IntegrityError:
        # Someone else asked at the same moment: theirs is the one.
        session.rollback()
        found = waiting(session)
        if found is None:
            raise
        return found
    try:
        get_queue().enqueue(
            JOB,
            row.id,
            job_id=job_id(row.id),
            job_timeout=int(RUN_LIMIT.total_seconds()),
            result_ttl=int(RUN_LIMIT.total_seconds()),
            failure_ttl=86400,
        )
    except RedisError:
        session.delete(row)
        session.commit()
        raise
    return row


def run(number: int) -> None:
    """Verify the chain for a verification asked for, and record it (the job).

    Args:
        number: The verification's id.
    """
    from aineca import audit  # noqa: PLC0415 - the package imports this module

    with Session(get_engine(), expire_on_commit=False) as session:
        row = session.get(AuditVerification, number, with_for_update=True)
        if row is None or row.started_at is not None or row.finished_at is not None:
            log.warning("audit verification %s is not waiting", number)
            return
        row.started_at = now()
        session.commit()
        try:
            report = audit.verify(session)
        except Exception:
            _stop(row)
            session.commit()
            raise
        # Counted as stopped meanwhile, and another one asked for: that one tells.
        row = session.get(AuditVerification, number, with_for_update=True, populate_existing=True)
        if row is None or row.finished_at is not None:
            log.warning("audit verification %s was counted as stopped meanwhile", number)
            session.rollback()
            return
        row.finished_at = now()
        row.outcome = "ok" if report.ok else "problems"
        row.entries, row.checkpoints = report.entries, report.checkpoints
        row.signed_up_to = report.signed_up_to
        row.key_fingerprints = list(report.key_fingerprints)
        row.problems = [
            {"kind": problem.kind, "seq": problem.seq, "message": problem.message}
            for problem in report.problems[:PROBLEMS_KEPT]
        ]
        row.problems_total = len(report.problems)
        audit.record(
            session,
            actor=row.requested_by,
            action="audit.verify",
            outcome="done" if report.ok else "failed",
            target="audit:chain",
            details={
                "verification": number,
                "entries": report.entries,
                "checkpoints": report.checkpoints,
                "signed_up_to": report.signed_up_to,
                "problems": len(report.problems),
            },
        )
        session.commit()
        if not report.ok:
            log.error("audit chain verification found %d problems", len(report.problems))
