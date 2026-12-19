# SPDX-License-Identifier: GPL-3.0-or-later
"""Keep the secrets of one-time links out of the logs.

Account setup, sign-up and e-mail change links carry their secret in the
address. Whatever writes an address to a log (gunicorn's access log, the
error log of a request that failed) cleans it here first.
"""

from __future__ import annotations

import logging
import re
from typing import Final
from urllib.parse import unquote

# "/register/sent" is a page, not a secret. Routing merges slashes and decodes
# the path, so the log does too before it looks.
_SECRET_LINK: Final = re.compile(
    r"(/+(?:setup|register|account/+email)/+)(?!sent(?:[/?#\s\"]|$))[^/?#\s\"]+",
    re.IGNORECASE,
)
HIDDEN: Final = "[hidden]"


def hide_secrets(text: str) -> str:
    """Hide the secret of a one-time link, wherever it is in a text.

    Args:
        text: A request line, a path, a referrer or a log message.

    Returns:
        The same if it holds no such link; otherwise its decoded form, with
        every secret replaced.
    """
    decoded = unquote(text)
    if not _SECRET_LINK.search(decoded):
        return text
    return _SECRET_LINK.sub(rf"\1{HIDDEN}", decoded)


class HideSecrets(logging.Filter):
    """A log filter that hides the secrets of one-time links in each record."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Clean the message and the traceback of a record.

        Args:
            record: The record, changed in place.

        Returns:
            Always true: the record is kept.
        """
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001 - a wrong log call: the handler reports it, never the caller
            return True
        cleaned = hide_secrets(message)
        if cleaned != message:
            record.msg, record.args = cleaned, None
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = hide_secrets(record.exc_text)
        return True
