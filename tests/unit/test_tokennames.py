# SPDX-License-Identifier: GPL-3.0-or-later
"""How token names are told apart, for the audit log that names them."""

from __future__ import annotations

import hashlib
import unicodedata

import pytest

from aineca import lookalikes, tokennames

# What folding makes of every code point, as the digests stored depend on it.
FOLDED_TABLE = "f705bcc3eba0a15ea51ad207624dfce7a23e21c1666406df8f28916cb9a0995c"


def test_folding_a_folded_name_changes_nothing() -> None:
    """Nor does a new Unicode or lookalike table, unless a migration follows."""
    assert unicodedata.unidata_version == "15.1.0", "another Unicode: see FOLDED_TABLE"
    table = hashlib.sha256()
    for code in range(0x110000):
        if 0xD800 <= code <= 0xDFFF:
            continue
        once = tokennames.fold(chr(code))
        assert tokennames.fold(once) == once, hex(code)
        table.update(once.encode() + b"\0")
    assert table.hexdigest() == FOLDED_TABLE, (
        "folding changed: names given before could be given again, unless a new "
        "migration derives api_token_names again"
    )


def test_lookalikes_fold_as_the_letter_they_look_like() -> None:
    for letter, latin in lookalikes.LOOKS_LIKE.items():
        assert tokennames.fold(letter) == tokennames.fold(latin), hex(ord(letter))


@pytest.mark.parametrize(
    ("one", "other"),
    [
        ("Backup", "backup"),
        ("backup  script", " backup script "),
        ("\uff22\uff21\uff23\uff2b\uff35\uff30", "backup"),  # full width
        ("b\u0430ckup", "backup"),  # Cyrillic a
        ("\u041a\u0415\u04ae", "KEY"),  # Cyrillic capitals
        ("\u13aadmin", "Admin"),  # Cherokee
        ("\u0430\u0301pi", "\u00e1pi"),  # with a combining accent
        ("\u03f2i", "ci"),  # Greek lunate sigma
        ("\u017foo", "foo"),  # long s
        # Drawn as nothing, or as a space.
        ("backup\ufe0f", "backup"),
        ("backup\u034f", "backup"),
        ("back\u3164up", "backup"),
        ("backup\u2800", "backup"),
        ("b\u0430ckup\U000e0100", "backup"),
        ("ba\U00016fe4ckup", "backup"),
        ("backup\U0001d159script", "backup script"),
    ],
)
def test_names_a_reader_cannot_tell_apart(one: str, other: str) -> None:
    assert tokennames.fold(one) == tokennames.fold(other)


@pytest.mark.parametrize(("one", "other"), [("backup", "backups"), ("ci", "cd"), ("été", "ete")])
def test_other_names_stay_apart(one: str, other: str) -> None:
    assert tokennames.fold(one) != tokennames.fold(other)


def test_the_digests_do_not_change() -> None:
    """Stored digests are compared with new ones: a change needs a migration."""
    assert tokennames.name_digest(1, "Backup") == bytes.fromhex(
        "deb3f817e8ccfeb975dd36521762b3529c168c4ec9f4c93f835a6efc5d548b2d"
    )
    assert tokennames.name_digest(1, "b\u0430ckup") == tokennames.name_digest(1, "Backup")
    assert tokennames.name_digest(2, "Backup") != tokennames.name_digest(1, "Backup")


def test_as_latin() -> None:
    assert lookalikes.as_latin("b\u0430ckup \u0405") == "backup S"
    assert lookalikes.as_latin("été") == "été"


@pytest.mark.parametrize("name", ["\u3164", "\ufe0f\u034f", " \u2800 "])
def test_a_name_that_shows_nothing_folds_to_nothing(name: str) -> None:
    assert tokennames.fold(name) == ""
