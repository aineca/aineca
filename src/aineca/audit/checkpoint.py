# SPDX-License-Identifier: GPL-3.0-or-later
"""Asking the audit key's signer for a checkpoint, from any process.

The web tier never imports :mod:`aineca.signer`: it names the signer's job by
its dotted path, which the signer checks against its allow-list.
"""

from __future__ import annotations

import uuid
from typing import Final

from flask import current_app
from rq.job import JobStatus
from sqlalchemy.orm import Session

from aineca.jobs import get_queue

CHECKPOINT_JOB: Final = "aineca.signer.jobs.sign_audit_checkpoint"
SIGNER_QUEUE_PREFIX: Final = "signer:"


class CheckpointNotConfiguredError(RuntimeError):
    """No audit key is configured (``audit_keystore`` and ``audit_key_id``)."""


def configured() -> bool:
    """Tell whether an audit key is configured.

    Returns:
        ``True`` if checkpoints can be asked for.
    """
    config = current_app.config
    return bool(config["AUDIT_KEYSTORE"] and config["AUDIT_KEY_ID"])


# The job the timer asks for: while it waits, the timer asks for no other.
TIMER_JOB_ID: Final = "checkpoint-timer"
_WAITING: Final = frozenset(
    {JobStatus.QUEUED, JobStatus.STARTED, JobStatus.DEFERRED, JobStatus.SCHEDULED}
)


def request_checkpoint(session: Session, *, actor: str, timer: bool = False) -> str | None:
    """Record the request, commit it, then queue a checkpoint job for the audit key's signer.

    Args:
        session: The database session; committed here, before the job is queued.
        actor: Who asks.
        timer: Whether the timer asks: then nothing is done while the job it
            asked for before still waits, as when the signer is down.

    Returns:
        The job's identifier, recorded with the request; None if the timer's
        previous job still waits.

    Raises:
        CheckpointNotConfiguredError: If no audit key is configured.
    """
    from aineca import audit  # noqa: PLC0415 - the package imports this module

    if not configured():
        raise CheckpointNotConfiguredError("audit_keystore and audit_key_id are not set")
    queue = get_queue(SIGNER_QUEUE_PREFIX + current_app.config["AUDIT_KEYSTORE"])
    if timer:
        job_id = TIMER_JOB_ID
        found = queue.fetch_job(job_id)
        if found is not None and found.get_status(refresh=False) in _WAITING:
            return None
    else:
        job_id = uuid.uuid4().hex
    audit.record(
        session,
        actor=actor,
        action="audit.checkpoint",
        outcome="requested",
        target="audit:chain",
        details={"job": job_id},
    )
    session.commit()
    queue.enqueue(
        CHECKPOINT_JOB, job_id=job_id, job_timeout=300, result_ttl=86400, failure_ttl=86400
    )
    return job_id
