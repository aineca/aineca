# SPDX-License-Identifier: GPL-3.0-or-later
"""scripts/version.py: every merge request gets its own version."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FILES = ("pyproject.toml", "src/aineca/__init__.py", "docs/openapi.json", "scripts/version.py")


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """A git repository holding the files with the version."""
    for name in FILES:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / name, tmp_path / name)
    for command in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "base"]):
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.org"]
        subprocess.run(["git", *identity, *command], cwd=tmp_path, check=True)
    return tmp_path


def _version(tree: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "scripts/version.py", *args],
        cwd=tree,
        capture_output=True,
        text=True,
        check=False,
    )


def test_an_unchanged_version_is_refused_until_bumped(tree: Path) -> None:
    result = _version(tree, "check", "HEAD")
    assert result.returncode == 1
    assert "version.py bump" in result.stderr
    assert _version(tree, "bump").returncode == 0
    assert _version(tree, "check", "HEAD").returncode == 0


def test_every_file_must_hold_the_same_version(tree: Path) -> None:
    assert _version(tree, "bump").returncode == 0
    shutil.copy(ROOT / "docs/openapi.json", tree / "docs/openapi.json")
    result = _version(tree, "check", "HEAD")
    assert result.returncode == 1
    assert "docs/openapi.json" in result.stderr
