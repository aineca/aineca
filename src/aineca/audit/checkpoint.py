# SPDX-License-Identifier: GPL-3.0-or-later
"""Asking the audit key's signer for a checkpoint, from any process.

The web tier never imports :mod:`aineca.signer`: it names the signer's job by
its dotted path, which the signer checks against its allow-list.
"""

from __future__ import annotations

from typing import Final

from flask import current_app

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


def request_checkpoint() -> str:
    """Queue a checkpoint job for the audit key's signer.

    Returns:
        The job's identifier.

    Raises:
        CheckpointNotConfiguredError: If no audit key is configured.
    """
    if not configured():
        raise CheckpointNotConfiguredError("audit_keystore and audit_key_id are not set")
    queue = get_queue(SIGNER_QUEUE_PREFIX + current_app.config["AUDIT_KEYSTORE"])
    job = queue.enqueue(CHECKPOINT_JOB, job_timeout=300, result_ttl=86400, failure_ttl=86400)
    return job.id
