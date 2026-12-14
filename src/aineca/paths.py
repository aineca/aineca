# SPDX-License-Identifier: GPL-3.0-or-later
"""Locate data shipped beside the code: migrations and user documentation."""

from __future__ import annotations

from importlib import resources
from pathlib import Path


def data_dir(name: str) -> Path:
    """Return a data directory, from the installed package or the source tree.

    The wheel carries ``migrations`` and ``docs/user`` under ``aineca/_data``;
    in a source checkout they sit at the repository root.

    Args:
        name: The directory relative to the repository root, such as
            ``"migrations"`` or ``"docs/user"``.

    Returns:
        The directory's path.
    """
    packaged = Path(str(resources.files("aineca"))) / "_data" / name
    if packaged.is_dir():
        return packaged
    return Path(__file__).resolve().parents[2] / name
