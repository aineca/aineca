# SPDX-License-Identifier: GPL-3.0-or-later
"""How API token names are told apart, for the audit log that names them.

An account gives each name once (ADR 0043): two names are the same when a
reader of the log could not tell them apart. Migration 0023 derives the
stored digests with this code: changing :func:`fold` needs a new migration
that derives ``api_token_names`` again from ``api_tokens`` and the audit
entries, or names taken before could be given again. That migration imports
this module by its path, which must therefore stay.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from typing import Final

from aineca import lookalikes

# Each pass may bring out what the last one hid: a capital lookalike only
# meets its Latin letter once lower-cased. Two passes reach a fixed point
# today; more than this means the tables changed, and folding stops.
_PASSES: Final = 8
# Unicode's default ignorable code points (DerivedCoreProperties), drawn as
# nothing; the input rules refuse some of them, not those that some scripts
# need, such as Mongolian variation selectors.
_IGNORABLE: Final = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f"
    "\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff"
    # Not in that property, yet drawn as nothing too.
    "\U00016fe4]"
)
# Drawn as a space: the braille blank, the empty notehead.
_BLANK: Final = re.compile("[\u2800\U0001d159]")


def _step(text: str) -> str:
    # The letter a lookalike is drawn as wins over what NFKC makes of it.
    text = lookalikes.as_latin(text)
    text = lookalikes.as_latin(unicodedata.normalize("NFKC", text))
    text = lookalikes.as_latin(unicodedata.normalize("NFKC", text.casefold()))
    text = _BLANK.sub(" ", _IGNORABLE.sub("", text))
    return unicodedata.normalize("NFC", text)


def fold(name: str) -> str:
    """A token's name as a reader of the audit log tells it from others.

    Compatible forms (full-width letters), case, letters that look like Latin
    ones, small or capital (a Cyrillic "a" in ``backup``), characters drawn
    as nothing, and runs of spaces are not told apart: all these are
    ``backup``. Folding a folded name changes nothing.

    Args:
        name: The name given.

    Returns:
        The folded name.

    Raises:
        RuntimeError: If folding does not settle, which no text tried so far
            does with today's tables (every code point, and fuzzing).
    """
    text = name
    for _ in range(_PASSES):
        folded = _step(text)
        if folded == text:
            return " ".join(text.split())
        text = folded
    raise RuntimeError("folding a token name does not settle")


def name_digest(user_id: int, name: str) -> bytes:
    """What ``api_token_names`` keeps of a name an account gave a token.

    A SHA-256 fingerprint of the account and the folded name: enough to
    refuse the name again, though short names can be found from it by
    trying them, so it is personal data, erased with the account's data
    (ADR 0019). The account is part of it, so that two accounts using one
    name cannot be matched.

    Args:
        user_id: The account.
        name: The name given.

    Returns:
        32 bytes.
    """
    return hashlib.sha256(f"{user_id}\n{fold(name)}".encode()).digest()
