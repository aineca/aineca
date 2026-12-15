# SPDX-License-Identifier: GPL-3.0-or-later
"""Fields shared by the API's schemas."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import marshmallow as ma


def computed(
    kind: str | list[str], value: Callable[[Any], Any], description: str = ""
) -> ma.fields.Function:
    """A field of an answer, worked out from the object.

    Args:
        kind: Its JSON type, which the specification cannot guess.
        value: Works the value out.
        description: What it is, for the specification.

    Returns:
        The field.
    """
    metadata: dict[str, Any] = {"type": kind}
    if description:
        metadata["description"] = description
    return ma.fields.Function(value, metadata=metadata)
