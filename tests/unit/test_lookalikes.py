# SPDX-License-Identifier: GPL-3.0-or-later
"""Letters that look like others."""

from __future__ import annotations

import pytest

from aineca import lookalikes
from aineca._confusables import CONFUSABLES

CYRILLIC_A = "\u0430"
CYRILLIC_APPLE = "\u0430\u0440\u0440\u04cf\u0435"  # reads "apple" from end to end


def _codes(text: str) -> list[str]:
    found = lookalikes.check("O", text)
    return [one.code for one in found.letters] if found else []


@pytest.mark.parametrize(
    "text",
    [
        "Example Ltd",
        "Soci\u00e9t\u00e9 G\u00e9n\u00e9rale",
        "I\u015f\u0131k",  # Turkish
        "\u00de\u00f3r",  # Icelandic
        "\u041e\u041e\u041e \u0420\u043e\u0433\u0430 \u0438",  # plainly Russian
        "\u0395\u03bb\u03ad\u03bd\u03b7",  # plainly Greek
        "\u5c71\u7530\u592a\u90ce",
        "\u0645\u062d\u0645\u062f",
        "www.example.org",
        "O2 10",
        "",
    ],
)
def test_ordinary_names(text: str) -> None:
    assert lookalikes.check("O", text) is None


@pytest.mark.parametrize(
    ("text", "codes"),
    [
        (f"Ex{CYRILLIC_A}mple", ["U+0430"]),
        (CYRILLIC_APPLE, ["U+0430", "U+0440", "U+04CF", "U+0435"]),
        ("\u0391\u0392 Ltd", ["U+0391", "U+0392"]),
        ("Zo\u0451", ["U+0435"]),  # under its two dots
        ("\uff21\uff22", ["U+FF21", "U+FF22"]),
        ("\U0001d40fay", ["U+1D40F"]),
    ],
)
def test_misleading_names(text: str, codes: list[str]) -> None:
    assert _codes(text) == codes


def test_letters_are_described() -> None:
    found = lookalikes.check("O", f"Ex{CYRILLIC_A}mple")
    assert found
    (one,) = found.letters
    assert (one.name, one.looks_like) == ("CYRILLIC SMALL LETTER A", "a")


@pytest.mark.parametrize(
    ("text", "shown", "codes"),
    [
        ("www.xn--80ak6aa92e.com", f"www.{CYRILLIC_APPLE}.com", 4),
        ("*.xn--bcher-kva.example", "*.b\u00fccher.example", 0),
        ("info@xn--pple-43d.com", f"info@{CYRILLIC_A}pple.com", 1),
        ("https://xn--pple-43d.com/xn--a", f"https://{CYRILLIC_A}pple.com/xn--a", 1),
    ],
)
def test_encoded_domains(text: str, shown: str, codes: int) -> None:
    found = lookalikes.check("dns", text)
    assert found
    assert (found.shown, len(found.letters)) == (shown, codes)


@pytest.mark.parametrize("label", ["xn--", "xn--zzzzzz999999999", "xn--\u00e9", "xn--a-\u202e"])
def test_broken_labels_are_left_as_they_are(label: str) -> None:
    found = lookalikes.check("dns", f"{label}.com")
    assert found is None or found.shown.isprintable()


def test_where_names_are_looked_for() -> None:
    identity = {
        "subject": {"CN": "a", "O": f"Ex{CYRILLIC_A}mple"},
        "san": {"dns": ["a.example", "xn--pple-43d.com"]},
    }
    assert [item.field for item in lookalikes.in_identity(identity)] == ["O", "dns"]
    assert lookalikes.in_identity({}) == []


def test_the_table() -> None:
    codes = [int(code, 16) for found in CONFUSABLES.values() for code in found.split()]
    assert len(codes) == len(set(codes)) > 1000
    assert min(codes) > 127
