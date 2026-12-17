#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fail if a user-facing string has no French translation.

Extracts the strings from the source as scripts/i18n_update.sh does, then checks
that the fr catalogue has every one of them translated and none fuzzy, and that
the en catalogue lists them all.
"""

from __future__ import annotations

# Runs Babel with fixed arguments, never with outside input.
import subprocess  # nosec B404
import sys
import tempfile
from pathlib import Path

from babel.messages.catalog import Catalog
from babel.messages.pofile import read_po

ROOT = Path(__file__).resolve().parents[1]
CATALOGUES = ROOT / "src" / "aineca" / "translations"


def extract() -> Catalog:
    """Extract the translatable strings from the source tree.

    Returns:
        The template catalogue.
    """
    with tempfile.TemporaryDirectory() as tmp:
        pot = Path(tmp) / "messages.pot"
        # This interpreter, with fixed arguments.
        subprocess.run(  # noqa: S603  # nosec B603
            [
                sys.executable, "-m", "babel.messages.frontend", "-q", "extract",
                "-F", str(ROOT / "babel.cfg"), "-k", "_l", "-k", "lazy_gettext",
                "--no-location", "-o", str(pot), str(ROOT / "src"),
            ],
            check=True,
        )  # fmt: skip
        with pot.open("rb") as handle:
            return read_po(handle)


def load(lang: str) -> Catalog:
    """Load a language's catalogue.

    Args:
        lang: The language code.

    Returns:
        The catalogue.
    """
    with (CATALOGUES / lang / "LC_MESSAGES" / "messages.po").open("rb") as handle:
        return read_po(handle, locale=lang)


def main() -> int:
    """Run the check.

    Returns:
        0 if every string is translated, 1 otherwise.
    """
    wanted = {message.id for message in extract() if message.id}
    problems: list[str] = []
    for lang in ("en", "fr"):
        catalogue = load(lang)
        present = {message.id for message in catalogue if message.id}
        problems += [
            f"{lang}: missing from catalogue: {mid!r}" for mid in sorted(wanted - present, key=str)
        ]
        problems += [
            f"{lang}: no longer used: {mid!r}" for mid in sorted(present - wanted, key=str)
        ]
        if lang == "en":
            continue
        for message in catalogue:
            if not message.id:
                continue
            strings = message.string if isinstance(message.string, tuple) else (message.string,)
            if not all(strings):
                problems.append(f"{lang}: not translated: {message.id!r}")
            if message.fuzzy:
                problems.append(f"{lang}: fuzzy, needs review: {message.id!r}")
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        print("Run scripts/i18n_update.sh, then translate the strings above.", file=sys.stderr)
        return 1
    print(f"translations complete: {len(wanted)} strings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
