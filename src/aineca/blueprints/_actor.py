# SPDX-License-Identifier: GPL-3.0-or-later
"""Who acts, for the audit chain.

Until accounts exist (phase 1, step 5), the web tier knows only the client's
address: actions are recorded as ``anonymous@<address>``.
"""

from __future__ import annotations

from flask import request


def current_actor() -> str:
    """Name who makes the current request.

    Returns:
        ``anonymous@<address>`` until authentication exists.
    """
    return f"anonymous@{request.remote_addr or 'unknown'}"
