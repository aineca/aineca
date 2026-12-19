# SPDX-License-Identifier: GPL-3.0-or-later
"""Letters that look like others, in names that people compare by eye.

The Cyrillic letter U+0430 is drawn as a Latin "a". Names in every script are welcome, so
such letters are not refused: whoever reads the name is told. Only what may
pass for a Latin name is reported, not every name in another script:

- a word that mixes Latin letters with lookalikes from elsewhere;
- a text written only with lookalikes, which reads as Latin from end to end;
- a domain name in another script, carried as ``xn--…``, which some programs
  show decoded.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Final

from aineca._confusables import CONFUSABLES

_LOOKS_LIKE: Final = {
    chr(int(code, 16)): letter for letter, codes in CONFUSABLES.items() for code in codes.split()
}
#: Each lookalike, with the Latin letter or digit it is drawn as.
LOOKS_LIKE: Final[Mapping[str, str]] = _LOOKS_LIKE
# Letters of living languages written in Latin: readers expect them.
_USUAL: Final = frozenset("\u0131\u00fe\u00de\u017f\u0192")
# A whole word in one of these reads as Latin; a whole word in Arabic does not.
_SIMILAR_SCRIPTS: Final = frozenset(
    {"ARMENIAN", "CHEROKEE", "COPTIC", "CYRILLIC", "FULLWIDTH", "GREEK", "LATIN", "LISU",
     "MATHEMATICAL", "SCRIPT", "DOUBLE-STRUCK", "BLACK-LETTER", "ROMAN", "SMALL"}
)  # fmt: skip
_ENCODED: Final = re.compile(r"[^\s/@]*\bxn--[^\s/@]*", re.IGNORECASE)


@dataclass(frozen=True)
class Letter:
    """A letter that looks like another one."""

    letter: str
    looks_like: str

    @property
    def code(self) -> str:
        """Its code point, such as ``U+0430``."""
        return f"U+{ord(self.letter):04X}"

    @property
    def name(self) -> str:
        """Its name in Unicode, such as ``CYRILLIC SMALL LETTER A``."""
        return unicodedata.name(self.letter, "?")


@dataclass(frozen=True)
class Lookalike:
    """A text that may pass for another one.

    Attributes:
        field: Where it is, such as ``O`` or ``dns``.
        text: The text.
        letters: The letters that look like others, each one once.
        shown: For a domain name, how some programs show it.
    """

    field: str
    text: str
    letters: tuple[Letter, ...]
    shown: str = ""


def _script(letter: str) -> str:
    return unicodedata.name(letter, "").partition(" ")[0]


def _letters(text: str) -> tuple[Letter, ...]:
    """The misleading letters of a text.

    Args:
        text: The text.

    Returns:
        Each one once, in order.
    """
    # Letters apart from their accents: the Cyrillic U+0451 is U+0435 with two dots.
    plain = unicodedata.normalize("NFD", text)
    words = [[c for c in word if c.isalpha()] for word in re.findall(r"[^\W_]+", plain)]
    words += [[c] for c in plain if c in _LOOKS_LIKE and not c.isalnum()]
    alike = {c for word in words for c in word if c in _LOOKS_LIKE and c not in _USUAL}
    latin = any(c.isascii() for word in words for c in word)
    # Letters that Latin does not have show which script the text is in.
    plainly_other = any(not c.isascii() and c not in alike for word in words for c in word)
    found: dict[str, None] = {}
    for word in words:
        suspects = [c for c in word if c in alike]
        mixed = any(c.isascii() for c in word)
        whole = len(suspects) == len(word) and (latin or not plainly_other)
        if mixed or (whole and all(_script(c) in _SIMILAR_SCRIPTS for c in suspects)):
            found.update(dict.fromkeys(suspects))
    return tuple(Letter(c, _LOOKS_LIKE[c]) for c in found)


def _decoded(domain: str) -> str:
    """A domain name with its ``xn--`` labels decoded.

    Args:
        domain: The name.

    Returns:
        The name as some programs show it; a label that cannot be decoded is
        kept.
    """
    labels = []
    for label in domain.split("."):
        shown = label
        if label.lower().startswith("xn--"):
            try:
                shown = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError, OverflowError):
                shown = label
        labels.append(shown if shown.isprintable() else label)
    return ".".join(labels)


def as_latin(text: str) -> str:
    """The text with each lookalike replaced by the Latin letter or digit it looks like.

    Args:
        text: The text.

    Returns:
        It as a reader may take it: ``backup`` written with a Cyrillic "a"
        reads ``backup``.
    """
    return "".join(_LOOKS_LIKE.get(letter, letter) for letter in text)


def check(field: str, text: str) -> Lookalike | None:
    """Look for what may mislead a reader in one text.

    Args:
        field: Where the text is.
        text: The text.

    Returns:
        What was found, if anything.
    """
    shown = _ENCODED.sub(lambda match: _decoded(match[0]), text)
    if shown != text:
        return Lookalike(field, text, _letters(shown), shown)
    letters = _letters(text)
    return Lookalike(field, text, letters) if letters else None


def _texts(identity: Mapping[str, Any]) -> Iterator[tuple[str, str]]:
    for attribute, value in identity.get("subject", {}).items():
        yield attribute, str(value)
    for kind, values in identity.get("san", {}).items():
        for value in values:
            yield kind, str(value)


def in_identity(identity: Mapping[str, Any]) -> list[Lookalike]:
    """Look at every name of a certificate or of a request.

    Args:
        identity: What :meth:`aineca.profiles.identity.Identity.content` gives.

    Returns:
        What may mislead, in order.
    """
    return _found(_texts(identity))


def in_account(user: Any) -> list[Lookalike]:
    """Look at an account's name and address.

    Args:
        user: The account.

    Returns:
        What may mislead, in order.
    """
    return _found([("display_name", user.display_name), ("email", user.email)])


def _found(texts: Iterable[tuple[str, str]]) -> list[Lookalike]:
    return [found for field, text in texts if (found := check(field, text))]
