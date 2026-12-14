# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from aineca.markdown import render


def test_renders_commonmark_and_tables() -> None:
    html = render("# Title\n\n| a | b |\n| - | - |\n| 1 | 2 |\n\n**bold**")
    assert "<h1>Title</h1>" in html
    assert "<table>" in html
    assert "<strong>bold</strong>" in html


def test_raw_html_is_escaped() -> None:
    html = render('<script>alert(1)</script>\n\n<img src=x onerror="alert(1)">')
    assert "<script" not in html
    assert "<img" not in html
    assert "&lt;script&gt;" in html


def test_dangerous_links_are_removed() -> None:
    html = render("[x](javascript:alert(1)) [y](data:text/html,hi) [z](https://aineca.org)")
    # The unsafe links stay as plain text, never as links.
    assert 'href="javascript' not in html
    assert 'href="data' not in html
    assert 'href="https://aineca.org"' in html
    assert 'rel="noopener noreferrer"' in html


def test_relative_links_are_kept() -> None:
    assert 'href="portal"' in render("[portal](portal)")
