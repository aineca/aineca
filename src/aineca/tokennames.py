# SPDX-License-Identifier: GPL-3.0-or-later
"""How API token names are told apart, for the audit log that names them.

An account gives each name once (ADR 0043): two names are the same when a
reader of the log could not tell them apart. Migration 0023 derives the
stored digests with this code: changing :func:`fold` needs a new migration
that derives ``api_token_names`` again from ``api_tokens`` and the audit
entries, or names taken before could be given again.
"""

from __future__ import annotations

import hashlib
import unicodedata
from typing import Final

from aineca import lookalikes

# Each pass may bring out what the last one hid: a capital lookalike only
# meets its Latin letter once lower-cased. A few passes reach a fixed point.
_PASSES: Final = 5


def _step(text: str) -> str:
    text = lookalikes.as_latin(unicodedata.normalize("NFKC", text))
    text = lookalikes.as_latin(unicodedata.normalize("NFKC", text.casefold()))
    return unicodedata.normalize("NFC", text)


def fold(name: str) -> str:
    """A token's name as a reader of the audit log tells it from others.

    Compatible forms (full-width letters), case, letters that look like Latin
    ones, small or capital (a Cyrillic "a" in ``backup``), and runs of spaces
    are not told apart: all these are ``backup``. Folding a folded name
    changes nothing.

    Args:
        name: The name given.

    Returns:
        The folded name.
    """
    text = name
    for _ in range(_PASSES):
        folded = _step(text)
        if folded == text:
            break
        text = folded
    return " ".join(text.split())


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
