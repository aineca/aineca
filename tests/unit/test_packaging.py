# SPDX-License-Identifier: GPL-3.0-or-later
"""Shell scripts of the Debian package."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

DEBIAN = Path(__file__).resolve().parents[2] / "packaging" / "debian"


def _warn(conf: Path, language: str) -> str:
    """Run the postinst's warn_retired_settings on ``conf``."""
    script = (DEBIAN / "postinst").read_text()
    function = re.search(r"^warn_retired_settings\(\) \{\n.*?^\}\n", script, re.S | re.M)
    assert function
    body = function.group(0).replace("conf=/etc/aineca/aineca.toml", f"conf={conf}")
    result = subprocess.run(
        ["/bin/sh", "-c", f"{body}warn_retired_settings"],
        env={"PATH": os.environ["PATH"], "LANGUAGE": language},
        capture_output=True,
        text=True,
        check=True,
    )
    assert not result.stdout
    return result.stderr


@pytest.mark.parametrize(
    ("language", "words"), [("en", "no longer exists"), ("fr", "n'existe plus")]
)
def test_postinst_names_the_retired_proxy_setting(
    tmp_path: Path, language: str, words: str
) -> None:
    conf = tmp_path / "aineca.toml"
    conf.write_text('secret_key_file = "/etc/aineca/secret_key"\n  proxy_fix_hops = 1\n')
    message = _warn(conf, language)
    assert words in message
    assert 'trusted_proxies = ["127.0.0.1", "::1"]' in message


def test_postinst_quiet_without_retired_settings(tmp_path: Path) -> None:
    conf = tmp_path / "aineca.toml"
    conf.write_text('trusted_proxies = ["127.0.0.1"]\n# proxy_fix_hops = 1 (old)\n')
    assert _warn(conf, "en") == ""
    assert _warn(tmp_path / "missing.toml", "en") == ""


def test_postinst_warns_on_configure() -> None:
    script = (DEBIAN / "postinst").read_text()
    configure = script[script.index("    configure)") :]
    assert "warn_retired_settings" in configure[: configure.index(";;")]


@pytest.mark.skipif(os.geteuid() == 0, reason="the wrapper switches to aineca for root")
@pytest.mark.parametrize(
    ("language", "words"), [("en", "run it as root"), ("fr", "à lancer en root")]
)
@pytest.mark.parametrize("command", ["aineca-manage", "aineca-signer"])
def test_wrappers_tell_who_may_run_them(command: str, language: str, words: str) -> None:
    result = subprocess.run(
        [str(DEBIAN / command), "some", "words"],
        env={"PATH": os.environ["PATH"], "LANGUAGE": language},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert words in result.stderr
    assert f"sudo {command} some words" in result.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="the wrapper switches to aineca for root")
@pytest.mark.parametrize("command", ["aineca-manage", "aineca-signer"])
def test_wrappers_complete_nothing_quietly(command: str) -> None:
    result = subprocess.run(
        [str(DEBIAN / command), "__complete", "users"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")
