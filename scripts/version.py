#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bump the version, or check that a change bumps it.

Each merge request gets its own version, so that apt sees every merged change
as an upgrade::

    python scripts/version.py bump               # 0.1.0.dev1 -> 0.1.0.dev2
    python scripts/version.py check origin/main  # fails unless newer
"""

from __future__ import annotations

import json
import re

# Runs git with fixed arguments, never with outside input.
import subprocess  # nosec B404
import sys
import tomllib
from pathlib import Path

from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = ROOT / "pyproject.toml"
INIT = ROOT / "src" / "aineca" / "__init__.py"
OPENAPI = ROOT / "docs" / "openapi.json"


def _in_pyproject(content: str) -> str:
    return str(tomllib.loads(content)["project"]["version"])


def bump() -> int:
    """Move to the next development version, in every file that holds it."""
    old = _in_pyproject(PYPROJECT.read_text())
    match = re.fullmatch(r"(.+\.dev)(\d+)", old)
    if not match:
        sys.stderr.write(f"{old} is not a development version: set the next one by hand\n")
        return 1
    new = f"{match[1]}{int(match[2]) + 1}"
    for path in (PYPROJECT, INIT, OPENAPI):
        content = path.read_text()
        if content.count(f'"{old}"') != 1:
            sys.stderr.write(f"{path.relative_to(ROOT)} does not hold {old} exactly once\n")
            return 1
        path.write_text(content.replace(f'"{old}"', f'"{new}"'))
    sys.stdout.write(f"{old} -> {new}\n")
    return 0


def check(base: str) -> int:
    """Compare with the version at a git revision.

    Args:
        base: The revision this change starts from or replaces.

    Returns:
        The exit status.
    """
    new = _in_pyproject(PYPROJECT.read_text())
    others = {
        "src/aineca/__init__.py": re.findall(r'^__version__ = "(.+)"$', INIT.read_text(), re.M),
        "docs/openapi.json": [json.loads(OPENAPI.read_text())["info"]["version"]],
    }
    for name, found in others.items():
        if found != [new]:
            sys.stderr.write(f"{name} has version {found}, pyproject.toml has {new}\n")
            return 1
    # git from PATH on purpose; base is a revision given by the developer or CI.
    shown = subprocess.run(  # noqa: S603  # nosec B603 B607
        ["git", "show", f"{base}:pyproject.toml"],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    old = _in_pyproject(shown.stdout)
    if Version(new) <= Version(old):
        sys.stderr.write(
            f"version {new} is not newer than {old} at {base}: run python scripts/version.py bump\n"
        )
        return 1
    sys.stdout.write(f"version {new}, after {old}\n")
    return 0


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["bump"]:
            sys.exit(bump())
        case ["check", revision]:
            sys.exit(check(revision))
        case _:
            sys.exit(__doc__)
