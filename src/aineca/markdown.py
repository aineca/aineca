# SPDX-License-Identifier: GPL-3.0-or-later
"""Sanitised Markdown rendering, shared by /help and (from phase 1) the portal home.

Two layers: markdown-it-py renders CommonMark with raw HTML disabled, then nh3
keeps only an allow-list of tags, attributes and URL schemes.
"""

from __future__ import annotations

from functools import cache
from typing import Final

import nh3
from markdown_it import MarkdownIt
from markupsafe import Markup

ALLOWED_TAGS: Final = frozenset(
    {
        "a", "abbr", "blockquote", "br", "code", "dd", "del", "dl", "dt", "em",
        "h1", "h2", "h3", "h4", "h5", "h6", "hr", "img", "kbd", "li", "ol", "p",
        "pre", "strong", "table", "tbody", "td", "th", "thead", "tr", "ul",
    }
)  # fmt: skip
ALLOWED_ATTRIBUTES: Final = {
    "a": {"href", "title"},
    "img": {"src", "alt", "title"},
    "th": {"align"},
    "td": {"align"},
    "abbr": {"title"},
}
ALLOWED_SCHEMES: Final = frozenset({"https", "mailto"})


@cache
def _parser() -> MarkdownIt:
    """Return the shared CommonMark parser.

    Returns:
        A parser with raw HTML off and tables on.
    """
    return MarkdownIt("commonmark", {"html": False}).enable("table")


def render(source: str) -> Markup:
    """Render Markdown to sanitised HTML.

    Args:
        source: Markdown text, possibly untrusted.

    Returns:
        HTML safe to insert into a page.
    """
    html = _parser().render(source)
    clean = nh3.clean(
        html,
        tags=set(ALLOWED_TAGS),
        attributes={tag: set(attrs) for tag, attrs in ALLOWED_ATTRIBUTES.items()},
        url_schemes=set(ALLOWED_SCHEMES),
        link_rel="noopener noreferrer",
    )
    # Safe: sanitised by nh3 just above.
    return Markup(clean)  # noqa: S704  # nosec B704
