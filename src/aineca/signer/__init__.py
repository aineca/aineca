# SPDX-License-Identifier: GPL-3.0-or-later
"""The signer: the only process that touches private keys.

One signer runs per key store and consumes that store's queue,
``signer:<store>``. It executes only the functions listed in
:data:`ALLOWED_FUNCTIONS`, so that write access to Valkey cannot make it run
arbitrary code. Each job on the list takes no key from its caller.
"""

from __future__ import annotations

from typing import Final

QUEUE_PREFIX: Final = "signer:"
ALLOWED_FUNCTIONS: Final[frozenset[str]] = frozenset(
    {
        "aineca.signer.jobs.sign_audit_checkpoint",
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
