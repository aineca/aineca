# SPDX-License-Identifier: GPL-3.0-or-later
"""What a text from outside may hold: the one place that decides (ADR 0035).

Nothing here repairs a text silently: what does not fit is refused, so that
what is checked, stored, signed and logged is what was sent. Escaping for HTML
or SQL is not done here either: it belongs where the text goes out.

Two kinds of text exist. A *line* names something (a person, a title, a part
of a certificate's subject): it holds no line break and nothing invisible. A
*prose* text (a comment, a description) may have several lines. Neither holds
control characters, nor the marks that reverse the reading direction, with
which one text shows as another.
"""

from __future__ import annotations

import json
import re
import unicodedata
from typing import Final

# Ceilings for what a form sends. Each use has its own limit below them.
LINE: Final = 1000
PROSE: Final = 20_000
LIST: Final = 1000

# Usual limits.
NAME: Final = 64  # of an account, a profile or a CA
TITLE: Final = 200  # of a person or a profile
TEXT: Final = 2000

# A key store's name: also a directory, a systemd instance and a file name.
KEY_STORE: Final = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")

_LAYOUT: Final = frozenset("\t\n\r")
_REPLACEMENT: Final = chr(0xFFFD)  # left by a decoder in place of broken bytes
# Embeddings, overrides and isolates of the reading direction.
_DIRECTION: Final = frozenset(map(chr, (*range(0x202A, 0x202F), *range(0x2066, 0x206A))))
# Control, format (invisible), surrogate, private-use and unassigned characters,
# and separators of lines and paragraphs. Unassigned ones are
# all drawn as the same box, so two names that differ by one look the same.
# A newer Unicode in Python accepts the characters it adds.
_NOT_IN_LINES: Final = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


class InputError(ValueError):
    """Raised for a text that is refused; the message says why, not what."""


def _noncharacter(char: str) -> bool:
    code = ord(char)
    return 0xFDD0 <= code <= 0xFDEF or code & 0xFFFE == 0xFFFE  # noqa: PLR2004


def _unusable(char: str) -> bool:
    if char in _LAYOUT:
        return False
    return (
        char in _DIRECTION
        or char == _REPLACEMENT
        or unicodedata.category(char) in {"Cc", "Cs"}
        or _noncharacter(char)
    )


_LABEL: Final = r"[A-Za-z0-9_-]{1,63}"
_HOST: Final = re.compile(
    rf"({_LABEL}(\.{_LABEL}){{0,126}}\.?|\[[0-9A-Fa-f:.]{{2,45}}\])(:[0-9]{{1,5}})?"
)


def is_host(text: str) -> bool:
    """Whether a text is a host name or an address, with or without a port.

    Args:
        text: The text, such as a ``Host`` header.

    Returns:
        True if it is one.
    """
    return _HOST.fullmatch(text) is not None


def is_usable(text: str) -> bool:
    """Whether a text holds only characters that some field accepts.

    Args:
        text: The text.

    Returns:
        False if it holds a control character, half of a character, a mark
        that changes the reading direction, or the trace of broken bytes.
    """
    return not any(map(_unusable, text))


def is_line(text: str) -> bool:
    """Whether a text can name something: one line, with nothing invisible.

    Args:
        text: The text.

    Returns:
        Whether it can.
    """
    return not any(
        unicodedata.category(c) in _NOT_IN_LINES or c == _REPLACEMENT or _noncharacter(c)
        for c in text
    )


def line(text: str, limit: int = LINE) -> str:
    """Check a text of one line.

    Args:
        text: What was sent.
        limit: The most characters it may have.

    Returns:
        The text without spaces around it, accents in their composed form.

    Raises:
        InputError: If it is too long, or holds a character it may not.
    """
    if len(text) > limit:
        raise InputError(f"at most {limit} characters")
    text = unicodedata.normalize("NFC", text.strip())
    if not is_line(text):
        raise InputError("control or invisible characters")
    return text


def prose(text: str, limit: int = PROSE) -> str:
    """Check a text that may have several lines.

    Args:
        text: What was sent.
        limit: The most characters it may have.

    Returns:
        The text without spaces around it, with plain line breaks.

    Raises:
        InputError: If it is too long, or holds a character it may not.
    """
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if len(text) > limit:
        raise InputError(f"at most {limit} characters")
    if not is_usable(text):
        raise InputError("control characters")
    return text.strip()


def whole(text: str, wrong: int = 0) -> int:
    """Read a whole number, written with the digits 0 to 9 only.

    Args:
        text: What was sent.
        wrong: What anything else gives, such as a number of ten digits.

    Returns:
        The number.
    """
    small = text.isascii() and text.isdigit() and len(text) < 10  # noqa: PLR2004
    return int(text) if small else wrong


def visible(text: str) -> str:
    """Show what a line may not hold by its code, as JSON writes it, for a log.

    Args:
        text: A text from anywhere.

    Returns:
        The text, on one line and with nothing hidden.
    """
    if is_line(text):
        return text
    return "".join(c if is_line(c) else json.dumps(c)[1:-1] for c in text)
