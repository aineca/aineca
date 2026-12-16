# SPDX-License-Identifier: GPL-3.0-or-later
"""The signer: the only process that touches private keys.

One signer runs per key store and consumes that store's queue,
``signer:<store>``. It executes only the functions listed in
:data:`ALLOWED_FUNCTIONS`, so that write access to Valkey cannot make it run
arbitrary code. No job on the list takes a key from its caller, nor anything
to sign: at most the number of an approved request, or of a CA, which the signer
reads and checks itself.
"""

from __future__ import annotations

from typing import Final

QUEUE_PREFIX: Final = "signer:"
ALLOWED_FUNCTIONS: Final[frozenset[str]] = frozenset(
    {
        "aineca.signer.jobs.issue_certificate",
        "aineca.signer.jobs.sign_audit_checkpoint",
        "aineca.signer.publication.certify_ocsp_key",
        "aineca.signer.publication.publish_crl",
        "aineca.signer.publication.sign_ocsp_responses",
    }
)
CHECKPOINT_JOB: Final = "aineca.signer.jobs.sign_audit_checkpoint"


def queue_name(store: str) -> str:
    """Return the queue a key store's signer consumes.

    Args:
        store: The key store's name.

    Returns:
        The queue name.
    """
    return f"{QUEUE_PREFIX}{store}"
