# SPDX-License-Identifier: GPL-3.0-or-later
"""How token names are told apart, for the audit log that names them."""

from __future__ import annotations

import pytest

from aineca import lookalikes, tokennames
from aineca.lookalikes import _LOOKS_LIKE

# Lookalikes of more than one letter: one of them is kept.
AMBIGUOUS = {
    ("0", "o"),
    ("1", "l"),
    ("i", "l"),
    ("o", "c"),
    ("s", "f"),
    ("|", "l"),
    ("\u2014", "l"),
}


def test_folding_a_folded_name_changes_nothing() -> None:
    for code in range(0x110000):
        if 0xD800 <= code <= 0xDFFF:
            continue
        once = tokennames.fold(chr(code))
        assert tokennames.fold(once) == once, hex(code)


def test_lookalikes_fold_as_the_letter_they_look_like() -> None:
    apart = {
        (tokennames.fold(letter), tokennames.fold(latin))
        for letter, latin in _LOOKS_LIKE.items()
        if tokennames.fold(letter) != tokennames.fold(latin)
    }
    assert apart <= AMBIGUOUS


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
