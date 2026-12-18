# SPDX-License-Identifier: GPL-3.0-or-later
"""Guards for the architecture decisions that code can check."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPDX = "SPDX-License-Identifier: GPL-3.0-or-later"


def test_web_application_never_loads_the_keystore() -> None:
    """ADR 0006: keys never in web workers (nor in aineca-manage)."""
    code = (
        "import sys\n"
        "import aineca.manage\n"
        "from aineca import create_app\n"
        "app = create_app({'SECRET_KEY': 'a-test-secret-of-at-least-32-bytes'})\n"
        "app.test_client().get('/')\n"
        "loaded = [m for m in sys.modules if m.startswith(('aineca.keystore', 'aineca.signer'))]\n"
        "assert not loaded, loaded\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
        env={"AINECA_CONFIG": "/dev/null", "PATH": "/usr/bin:/bin"},
    )
    assert result.returncode == 0, result.stderr


def test_every_source_file_has_an_spdx_header() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_spdx.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
