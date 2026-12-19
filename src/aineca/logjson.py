# SPDX-License-Identifier: GPL-3.0-or-later
"""The services' logs, one JSON object per line.

Each line holds the time (UTC), the level, the service, the logger and the
message; after a failure, its traceback; for a request in the access log, its
fields. A line break or a control character in a value stays inside its JSON
string: nothing from outside can start a line of its own. Every value is in
ASCII, other characters escaped.

The web service, the job worker and ``aineca-signer serve`` write these lines;
commands that a person runs keep plain text.
"""

from __future__ import annotations

import datetime
import json
import logging
import sys
from typing import Any, Final

from aineca.logsecrets import HideSecrets

# What a record may carry besides its message, by attribute name.
EXTRA: Final = ("request",)

# Marks the handler set up here, to replace it and only it.
OWN: Final = "_aineca_json"


class JsonFormatter(logging.Formatter):
    """Format a record as one line of JSON."""

    def __init__(self, service: str = "aineca") -> None:
        """Create the formatter.

        Args:
            service: The service the lines come from, such as ``aineca-web``.
        """
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        """Write a record as a JSON object.

        Args:
            record: The record.

        Returns:
            One line, without its line break.
        """
        moment = datetime.datetime.fromtimestamp(record.created, datetime.UTC)
        line: dict[str, Any] = {
            "time": moment.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname.lower(),
            "service": self.service,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info and not record.exc_text:
            record.exc_text = self.formatException(record.exc_info)
        if record.exc_text:
            line["exception"] = record.exc_text
        if record.stack_info:
            line["stack"] = self.formatStack(record.stack_info)
        for name in EXTRA:
            value = getattr(record, name, None)
            if value is not None:
                line[name] = value
        return json.dumps(line, default=str, separators=(",", ":"))


def setup(service: str, level: int | str = logging.INFO) -> None:
    """Send every log of this process to standard error as JSON, secrets hidden.

    Args:
        service: The service's name, written on each line.
        level: The lowest level written.
    """
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter(service))
    handler.addFilter(HideSecrets())
    setattr(handler, OWN, True)
    root = logging.getLogger()
    # Called again, as by the tests: one line per record still.
    for found in root.handlers[:]:
        if getattr(found, OWN, False):
            root.removeHandler(found)
    root.addHandler(handler)
    root.setLevel(level.upper() if isinstance(level, str) else level)
