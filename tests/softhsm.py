# SPDX-License-Identifier: GPL-3.0-or-later
"""SoftHSMv2 for the PKCS#11 tests: a private token directory per test session.

The module and ``softhsm2-util`` are found through ``TEST_SOFTHSM2_MODULE`` and
``TEST_SOFTHSM2_UTIL``, or in Debian's locations. Without them the tests are
skipped, unless ``TEST_REQUIRE_SERVICES=1`` (as in CI) makes that a failure.

SoftHSMv2 reads its configuration and token list when the module is first
initialised, so every token is created before any test loads the module.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

MODULE_CANDIDATES = (
    "/usr/lib/softhsm/libsofthsm2.so",
    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
)
PIN = b"user-pin-0123456789"
SO_PIN = "so-pin-0123456789"
TOKENS = ("populated", "fresh", "planted", "ceremony")


@dataclass(frozen=True)
class SoftHsm:
    """A SoftHSMv2 set up for the tests.

    Attributes:
        module: Path of libsofthsm2.so.
        directory: The private token directory.
    """

    module: str
    directory: Path


def _missing(message: str) -> None:
    if os.environ.get("TEST_REQUIRE_SERVICES") == "1":
        pytest.fail(message)
    pytest.skip(message)


def _find() -> tuple[str, str]:
    module = os.environ.get("TEST_SOFTHSM2_MODULE") or next(
        (path for path in MODULE_CANDIDATES if Path(path).is_file()), ""
    )
    util = os.environ.get("TEST_SOFTHSM2_UTIL") or shutil.which("softhsm2-util") or ""
    if not module or not Path(module).is_file():
        _missing("SoftHSMv2 is not installed (set TEST_SOFTHSM2_MODULE)")
    if not util:
        _missing("softhsm2-util is not installed (set TEST_SOFTHSM2_UTIL)")
    return module, util


@pytest.fixture(scope="session")
def softhsm(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SoftHsm]:
    """Create a token directory with the test tokens, and point SoftHSMv2 at it.

    Yields:
        The set-up SoftHSMv2.
    """
    module, util = _find()
    directory = tmp_path_factory.mktemp("softhsm")
    (directory / "tokens").mkdir()
    config = directory / "softhsm2.conf"
    config.write_text(
        f"directories.tokendir = {directory / 'tokens'}\n"
        "objectstore.backend = file\n"
        "log.level = ERROR\n"
    )
    previous = os.environ.get("SOFTHSM2_CONF")
    os.environ["SOFTHSM2_CONF"] = str(config)
    for label in TOKENS:
        subprocess.run(
            [util, "--module", module, "--init-token", "--free", "--label", label,
             "--pin", PIN.decode(), "--so-pin", SO_PIN],
            check=True,
            capture_output=True,
        )  # fmt: skip
    yield SoftHsm(module, directory)
    if previous is None:
        os.environ.pop("SOFTHSM2_CONF", None)
    else:
        os.environ["SOFTHSM2_CONF"] = previous
