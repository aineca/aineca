# SPDX-License-Identifier: GPL-3.0-or-later
"""The architecture decision records and their index agree."""

from __future__ import annotations

import re
from pathlib import Path

ADR = Path(__file__).resolve().parents[2] / "docs" / "adr"
ROW = re.compile(r"^\| \[(\d{4})\]\(([^)]*)\) \|[^|]*\| ([^|]+?) \|$", re.M)


def _status(record: Path) -> str:
    found = re.search(r"^- Status: (.*?)\n- Date:", record.read_text(), re.M | re.S)
    assert found, f"{record.name} has no status line"
    return " ".join(found.group(1).split())


def _first_word(text: str) -> str:
    return text.split(maxsplit=1)[0].rstrip(",")


def test_the_index_gives_each_record_its_status() -> None:
    rows = ROW.findall((ADR / "README.md").read_text())
    numbers = [number for number, _, _ in rows]
    assert len(numbers) == len(set(numbers)), "a record is listed twice"
    records = {path.name[:4]: path for path in ADR.glob("[0-9][0-9][0-9][0-9]-*.md")}
    assert set(numbers) == set(records), "the index and the records differ"
    for number, link, listed in rows:
        record = records[number]
        assert link == record.name, f"ADR {number}: the index links to {link}"
        status = _status(record)
        assert _first_word(listed) == _first_word(status), f"ADR {number}: index and record differ"
        part_open = status.startswith("Accepted") and "Proposed" in status
        assert ("in part" in listed) == part_open, f"ADR {number}: say what is still open"
        superseded = re.match(r"Superseded by (\d{4})", listed)
        if superseded:
            assert f"ADR {superseded.group(1)}" in status, (
                f"ADR {number}: superseded by another record"
            )
