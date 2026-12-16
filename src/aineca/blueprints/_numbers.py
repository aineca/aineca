# SPDX-License-Identifier: GPL-3.0-or-later
"""Numbers read from addresses, kept within what the database holds.

PostgreSQL does not answer "not found" to a number larger than its column: it
refuses the query. Such a number names nothing, so it stops here.
"""

from __future__ import annotations

from typing import Any, Final

from flask import Flask, request
from werkzeug.routing import IntegerConverter, Map

# The largest numbers PostgreSQL's integer and bigint columns hold.
INTEGER: Final = 2**31 - 1
BIGINT: Final = 2**63 - 1


class _Integer(IntegerConverter):
    """``<int:…>`` in a route: a larger number is an address that does not exist."""

    largest = INTEGER

    def __init__(self, url_map: Map, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("max", self.largest)
        super().__init__(url_map, *args, **kwargs)


class _BigInteger(_Integer):
    """``<bigint:…>`` in a route, for the numbers of the audit log."""

    largest = BIGINT


def init_app(app: Flask) -> None:
    """Bound the numbers in every route added after this call.

    Args:
        app: The application.
    """
    app.url_map.converters.update(int=_Integer, bigint=_BigInteger)


def before(largest: int = INTEGER) -> int | None:
    """The ``before`` argument of a list, newest first.

    Args:
        largest: The largest number the listed column holds.

    Returns:
        The number to list from, or None without a readable one.
    """
    number = request.args.get("before", type=int)
    return None if number is None else max(0, min(number, largest))
