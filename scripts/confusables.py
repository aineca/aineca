# SPDX-License-Identifier: GPL-3.0-or-later
"""Make src/aineca/_confusables.py from Unicode's list of lookalikes (UTS 39).

    curl -O https://www.unicode.org/Public/security/latest/confusables.txt
    python scripts/confusables.py confusables.txt

Run it for a new version of Unicode. Only the characters that look like one
Latin letter or digit are kept.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "src" / "aineca" / "_confusables.py"

HEADER = '''# SPDX-License-Identifier: GPL-3.0-or-later
"""Characters that look like a Latin letter or a digit. Made by scripts/confusables.py.

From confusables.txt, version {version}, of the Unicode Security Mechanisms (UTS 39).
Copyright (c) 1991-{year} Unicode, Inc., under the Unicode License v3
(https://www.unicode.org/license.txt).
"""

from __future__ import annotations

from typing import Final

# For each letter or digit, the code points of what looks like it.
CONFUSABLES: Final[dict[str, str]] = {{
'''


def main() -> None:
    """Write the table."""
    text = Path(sys.argv[1]).read_text(encoding="utf-8-sig")
    found: dict[str, list[int]] = {}
    for line in text.splitlines():
        fields = [field.strip() for field in line.partition("#")[0].split(";")]
        if len(fields) < 2 or " " in fields[1]:  # noqa: PLR2004
            continue
        source, target = int(fields[0], 16), chr(int(fields[1], 16))
        if source > 127 and target.isascii() and target.isalnum():  # noqa: PLR2004
            found.setdefault(target, []).append(source)
    version = re.search(r"^# Version: (\S+)", text, re.M)
    year = re.search(r"^# Date: (\d{4})", text, re.M)
    if version is None or year is None:
        raise SystemExit("this is not confusables.txt")
    out = [HEADER.format(version=version[1], year=year[1])]
    for target in sorted(found):
        out.append(f'    "{target}": (\n')
        line = ""
        for word in (f"{code:X}" for code in sorted(found[target])):
            if len(line) + len(word) > 80:  # noqa: PLR2004
                out.append(f'        "{line} "\n')
                line = ""
            line = f"{line} {word}".strip()
        out.append(f'        "{line}"\n    ),\n')
    out.append("}\n")
    TARGET.write_text("".join(out), encoding="utf-8")


if __name__ == "__main__":
    main()
