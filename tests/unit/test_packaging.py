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


def _directives(unit: Path) -> list[tuple[str, str]]:
    """The ``Key=value`` lines of a systemd unit, in order, repeats kept."""
    found = []
    for line in unit.read_text().splitlines():
        if line and not line.startswith(("#", "[")):
            key, _, value = line.partition("=")
            found.append((key, value))
    return found


SERVICES = sorted((DEBIAN / "systemd").glob("*.service"))
# The value that counts is the last one given.
CONFINED = {
    "LimitCORE": "0",
    "ProtectProc": "invisible",
    "MemoryDenyWriteExecute": "yes",
    "SystemCallErrorNumber": "EPERM",
    "NoNewPrivileges": "yes",
    "ProtectSystem": "strict",
    "CapabilityBoundingSet": "",
}
# Lists that an empty value empties again.
FILTERS = ["@system-service", "~@privileged"]


@pytest.mark.parametrize("unit", SERVICES, ids=lambda p: p.name)
def test_every_service_is_confined(unit: Path) -> None:
    directives = _directives(unit)
    last = dict(directives)
    assert {k: last.get(k) for k in CONFINED} == CONFINED
    filters = [v for k, v in directives if k == "SystemCallFilter"]
    since_reset = filters[len(filters) - filters[::-1].index("") :] if "" in filters else filters
    assert since_reset == FILTERS


def test_signers_write_only_their_own_state() -> None:
    directives = _directives(DEBIAN / "systemd" / "aineca-signer@.service")
    # Everything else is read-only, the key stores included.
    assert dict(directives)["ProtectSystem"] == "strict"
    writable = {
        "ReadWritePaths",
        "ReadWriteDirectories",
        "BindPaths",
        "StateDirectory",
        "RuntimeDirectory",
        "CacheDirectory",
        "LogsDirectory",
        "ConfigurationDirectory",
    }
    assert [(k, v) for k, v in directives if k in writable] == [
        ("StateDirectory", "aineca-signer-state/%i")
    ]
    assert dict(directives)["StateDirectoryMode"] == "0700"


def _move_notes(tmp_path: Path) -> subprocess.CompletedProcess[str]:
    script = (DEBIAN / "postinst").read_text()
    found = [
        re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", script, re.S | re.M)
        for name in ("say", "move_checkpoint_notes")
    ]
    assert all(found)
    body = "".join(f.group(0) for f in found if f)
    body = re.sub(r" -o [a-z-]+ -g [a-z-]+", "", body)
    body = body.replace("aineca-signer:1", f"{os.getuid()}:1").replace("%U:%h", "%u:%h")
    body = body.replace("/var/lib/", f"{tmp_path}/")
    return subprocess.run(
        ["/bin/sh", "-c", f"{body}move_checkpoint_notes"],
        env={"PATH": os.environ["PATH"], "LANGUAGE": "en"},
        capture_output=True,
        text=True,
        check=True,
    )


def test_postinst_moves_the_checkpoint_notes(tmp_path: Path) -> None:
    """The notes of earlier versions go to each signer's state directory."""
    old = tmp_path / "aineca-signer"
    old.mkdir()
    (old / "audit-checkpoint-issuing.json").write_text("issuing")
    (old / "audit-checkpoint-audit.json").write_text("audit, new")
    kept = tmp_path / "aineca-signer-state" / "audit"
    kept.mkdir(parents=True)
    (kept / "audit-checkpoint-audit.json").write_text("audit, kept")
    first = _move_notes(tmp_path)
    _move_notes(tmp_path)  # safe to run again
    state = tmp_path / "aineca-signer-state"
    assert (state / "issuing" / "audit-checkpoint-issuing.json").read_text() == "issuing"
    assert (state / "issuing").stat().st_mode & 0o777 == 0o700
    assert state.stat().st_mode & 0o777 == 0o755
    # A note already in place is never overwritten; the old one stays, and
    # the administrator is told.
    assert (kept / "audit-checkpoint-audit.json").read_text() == "audit, kept"
    assert sorted(p.name for p in old.iterdir()) == ["audit-checkpoint-audit.json"]
    assert "stays where it is" in first.stderr


@pytest.mark.parametrize("name", ["..", ".", "", "-x", "Up", "a b", "a" * 64])
def test_postinst_moves_only_notes_named_after_a_store(tmp_path: Path, name: str) -> None:
    old = tmp_path / "aineca-signer"
    old.mkdir()
    (old / f"audit-checkpoint-{name}.json").write_text("odd")
    (tmp_path / "keep").mkdir(mode=0o751)
    _move_notes(tmp_path)
    assert (old / f"audit-checkpoint-{name}.json").read_text() == "odd"
    assert not (tmp_path / "aineca-signer-state").exists()
    assert (tmp_path / "keep").stat().st_mode & 0o777 == 0o751


def test_postinst_moves_no_link(tmp_path: Path) -> None:
    old = tmp_path / "aineca-signer"
    old.mkdir()
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text("not a note")
    (old / "audit-checkpoint-issuing.json").symlink_to(elsewhere)
    (old / "audit-checkpoint-ocsp.json").hardlink_to(elsewhere)
    _move_notes(tmp_path)
    assert not (tmp_path / "aineca-signer-state").exists()
    assert elsewhere.read_text() == "not a note"
