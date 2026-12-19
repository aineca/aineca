# SPDX-License-Identifier: GPL-3.0-or-later
"""Names of the signers' queues and of the jobs they run.

The web tier queues these jobs and the signer allows only these: both read
the names here. This module imports nothing, so the web tier names the jobs
without importing the signer.
"""

from __future__ import annotations

from typing import Final

SIGNER_QUEUE_PREFIX: Final = "signer:"
ISSUE_JOB: Final = "aineca.signer.jobs.issue_certificate"
CHECKPOINT_JOB: Final = "aineca.signer.jobs.sign_audit_checkpoint"
CRL_JOB: Final = "aineca.signer.publication.publish_crl"
RESPONDER_JOB: Final = "aineca.signer.publication.certify_ocsp_key"
OCSP_JOB: Final = "aineca.signer.publication.sign_ocsp_responses"


def signer_queue(store: str) -> str:
    """Return the queue a key store's signer consumes.

    Args:
        store: The key store's name.

    Returns:
        The queue name.
    """
    return f"{SIGNER_QUEUE_PREFIX}{store}"
