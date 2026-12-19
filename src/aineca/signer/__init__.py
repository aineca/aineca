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

from aineca.jobs.guard import allow_list
from aineca.jobs.names import CHECKPOINT_JOB, CRL_JOB, ISSUE_JOB, OCSP_JOB, RESPONDER_JOB

# Each function, with the types of its arguments: a request's or a CA's number.
ALLOWED_FUNCTIONS: Final = allow_list(
    {
        ISSUE_JOB: (int,),
        CHECKPOINT_JOB: (),
        RESPONDER_JOB: (int,),
        CRL_JOB: (int,),
        OCSP_JOB: (int,),
    }
)
