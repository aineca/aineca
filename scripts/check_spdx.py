#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fail if a source file lacks the SPDX licence header in its first lines."""

from __future__ import annotations

# Runs git with fixed arguments, never with outside input.
import subprocess  # nosec B404
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEADER = "SPDX-License-Identifier: GPL-3.0-or-later"
CHECKED_SUFFIXES = {
    ".py", ".sh", ".html", ".css", ".js", ".toml", ".cfg", ".ini", ".yml", ".yaml",
    ".mako", ".po", ".svg", ".conf", ".service", ".j2",
}  # fmt: skip
# Third-party or generated files, which keep their own headers.
EXEMPT_PARTS = {"vendor"}
EXEMPT_FILES = {"requirements/runtime.txt", "requirements/dev.txt"}
HEAD_LINES = 6


def candidates() -> list[Path]:
    """List the files in the repository, tracked or not (but not ignored).

    Returns:
        Paths relative to the repository root.
    """
    # git from PATH on purpose: the developer's or CI's own git.
    output = subprocess.run(  # nosec B603 B607
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout
    return [Path(name) for name in output.decode().split("\0") if name]


def needs_header(path: Path) -> bool:
    """Tell whether a file must carry the header.

    Args:
        path: The file, relative to the repository root.

    Returns:
        Whether it is a source file subject to the rule.
    """
    if EXEMPT_PARTS & set(path.parts) or path.as_posix() in EXEMPT_FILES:
        return False
    full = ROOT / path
    if not full.is_file():
        return False
    if path.suffix in CHECKED_SUFFIXES:
        return True
    with full.open("rb") as handle:
        return handle.read(2) == b"#!"


def main() -> int:
    """Check every candidate file.

    Returns:
        0 if all have the header, 1 otherwise.
    """
    missing = []
    for path in candidates():
        if not needs_header(path):
            continue
        with (ROOT / path).open(encoding="utf-8", errors="replace") as handle:
            head = "".join(handle.readline() for _ in range(HEAD_LINES))
        if HEADER not in head:
            missing.append(path.as_posix())
    for name in missing:
        print(f"missing SPDX header: {name}", file=sys.stderr)
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
