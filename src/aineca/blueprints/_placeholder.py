# SPDX-License-Identifier: GPL-3.0-or-later
"""The placeholder page each role shows until its features arrive."""

from __future__ import annotations

from flask import render_template
from flask_babel import LazyString


def placeholder(title: LazyString, summary: LazyString, planned: list[LazyString]) -> str:
    """Render a role's placeholder page.

    Args:
        title: The page heading.
        summary: One paragraph on what the role is for.
        planned: What the role will offer, one item per entry.

    Returns:
        The rendered page.
    """
    return render_template("placeholder.html", title=title, summary=summary, planned=planned)
