# SPDX-License-Identifier: GPL-3.0-or-later
"""Shell scripts of the Debian package."""

from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import sys
import tomllib
from importlib.metadata import packages_distributions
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


def _as_root(tmp_path: Path, command: str, words: list[str], *, terminal: tuple[bool, ...]) -> str:
    """Run a wrapper as if root, with a terminal on the given ones of fds 0, 1, 2."""
    for name, body in (
        ("id", 'case "$1" in -u) echo 0 ;; *) echo root ;; esac'),
        ("runuser", 'echo "runuser $*"'),
    ):
        stub = tmp_path / name
        stub.write_text(f"#!/bin/sh\n{body}\n")
        stub.chmod(0o755)
    leader, follower = os.openpty()
    out = tmp_path / "out"
    try:
        with out.open("w") as plain:
            streams = [follower if on else plain.fileno() for on in terminal]
            if not terminal[0]:
                streams[0] = subprocess.DEVNULL
            subprocess.run(
                [str(DEBIAN / command), *words],
                env={"PATH": f"{tmp_path}:{os.environ['PATH']}"},
                stdin=streams[0],
                stdout=streams[1],
                stderr=streams[2],
                check=True,
            )
        said = out.read_text()
        if terminal[1]:
            said += os.read(leader, 4096).decode()
    finally:
        os.close(leader)
        os.close(follower)
    return said.strip()


@pytest.mark.parametrize(
    ("terminal", "words", "pty"),
    [
        ((True, True, True), ["users", "list"], True),
        ((True, False, True), ["users", "list"], False),
        ((True, True, False), ["users", "list"], False),
        ((False, True, True), ["users", "list"], False),
        ((True, True, True), ["__complete", "users"], False),
    ],
)
@pytest.mark.parametrize("command", ["aineca-manage", "aineca-signer"])
def test_wrappers_give_a_session_a_terminal_of_its_own(
    tmp_path: Path, command: str, terminal: tuple[bool, ...], words: list[str], pty: bool
) -> None:
    """At a terminal, root's commands switch user on a new one; otherwise not."""
    said = _as_root(tmp_path, command, words, terminal=terminal)
    assert said.startswith("runuser --pty -u " if pty else "runuser -u "), said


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


def test_signers_read_only_their_own_settings() -> None:
    directives = _directives(DEBIAN / "systemd" / "aineca-signer@.service")
    assert ("Environment", "AINECA_CONFIG=/etc/aineca-signer/%i.toml") in directives
    assert [v for k, v in directives if k == "SupplementaryGroups"] == []
    script = (DEBIAN / "postinst").read_text()
    # Earlier versions put the signer in the web tier's group: it leaves it.
    assert "adduser --quiet aineca-signer aineca" not in script
    assert "gpasswd -d aineca-signer aineca >/dev/null" in script
    assert "install -d -o root -g aineca-signer -m 0750 /etc/aineca-signer" in script
    assert "split_signer_settings\n" in script
    # Not the web tier's environment, which may name its own files.
    assert [v for k, v in directives if k == "EnvironmentFile"] == []
    # Only signers that have their file restart; purge takes the files away.
    assert "'aineca-signer@*.service' >/dev/null" not in script
    assert "        restart_signers\n" in _functions("restart_or_wait_for_migrations")
    assert '            restart_or_wait_for_migrations "$2"\n' in script
    assert "rm -rf /etc/aineca-signer\n" in (DEBIAN / "postrm").read_text()
    assert (
        'signer.toml" "$STAGE/usr/share/doc/aineca/examples/signer.toml"'
        in (DEBIAN / "build.sh").read_text()
    )


@pytest.mark.parametrize(
    ("members", "removed"), [("aineca-owner,aineca-signer", True), ("aineca-owner", False)]
)
def test_an_upgrade_takes_the_signer_out_of_the_web_tiers_group(
    tmp_path: Path, members: str, removed: bool
) -> None:
    """The signer an earlier version put in the group "aineca" leaves it.

    Debian 13's deluser refuses a name with a dash when it takes a user out
    of a group: the stub does the same. gpasswd fails when the user is not
    in the group: it runs only when the signer is.
    """
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    calls = tmp_path / "calls"
    _stub(
        bin_ / "getent",
        f'[ "$*" = "-s files group aineca" ] && echo "aineca:x:990:{members}" && exit 0\n'
        '[ "$1" = passwd ]\n',
    )
    # What the system says, as versions before this one asked it.
    groups = "aineca-signer aineca" if removed else "aineca-signer"
    _stub(bin_ / "id", f'echo "{groups}"\n')
    for name in ("adduser", "gpasswd"):
        _stub(bin_ / name, f'echo "{name} $*" >> {calls}\n')
    _stub(
        bin_ / "deluser",
        f'echo "deluser $*" >> {calls}\n'
        'for arg; do case "$arg" in --*) ;; *-*)\n'
        '    echo "invalid characters in input string" >&2; exit 255;; esac; done\n',
    )
    done = subprocess.run(
        ["/bin/sh", "-c", f"set -e\n{_functions('create_users')}create_users\necho done"],
        env={"PATH": f"{bin_}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout == "done\n"
    made = calls.read_text().splitlines()
    assert ("gpasswd -d aineca-signer aineca" in made) is removed
    assert not [call for call in made if call.startswith("deluser")]
    assert re.search(r"^\s*deluser\b", (DEBIAN / "postinst").read_text(), re.M) is None


def test_the_sample_signer_file_loads(monkeypatch: pytest.MonkeyPatch) -> None:
    from aineca.config import load_settings

    for name in list(os.environ):
        if name.startswith("AINECA_"):
            monkeypatch.delenv(name)
    settings = load_settings(
        environ={"AINECA_CONFIG": str(DEBIAN / "signer.toml")}, require_secret_key=False
    )
    assert list(settings["KEYSTORES"]) == ["issuing-p384"]
    assert settings["SECRET_KEY"] == ""


def _stub(path: Path, text: str) -> None:
    path.write_text("#!/bin/sh\n" + text)
    path.chmod(0o755)


def test_postinst_restarts_only_signers_that_read_their_file(tmp_path: Path) -> None:
    """A signer whose file is missing or unreadable keeps running as it is."""
    script = (DEBIAN / "postinst").read_text()
    found = [
        re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", script, re.S | re.M)
        for name in ("say", "split_signer_settings", "restart_signers")
    ]
    assert all(found)
    etc, bin_ = tmp_path / "etc", tmp_path / "bin"
    (etc / "aineca-signer").mkdir(parents=True)
    (etc / "default").mkdir()
    (bin_ / "venv" / "bin").mkdir(parents=True)
    for store in ("good", "bad"):
        (etc / "aineca-signer" / f"{store}.toml").write_text(store)
    (etc / "default" / "aineca").write_text(
        "AINECA_GUNICORN_WORKERS=5\n#AINECA_OFF=1\nAINECA_REDIS_URL=redis://:secret@h\n"
        "export AINECA_PUBLIC_URL=https://x\n"
    )
    log = tmp_path / "restarted"
    _stub(
        bin_ / "systemctl",
        f'[ "$1" = try-restart ] && echo "$2" >>{log}\n'
        '[ "$1" = list-units ] && printf "%s loaded active running x\\n" '
        "aineca-signer@good.service aineca-signer@bad.service aineca-signer@none.service\n"
        "exit 0\n",
    )
    _stub(bin_ / "runuser", 'shift 3\nexec "$@"\n')
    _stub(bin_ / "env", 'export "$1"; shift; exec "$@"\n')
    _stub(
        bin_ / "venv" / "bin" / "python",
        'case "$*" in\n'
        '  *out-of-reach*) echo "good database_url" ;;\n'
        "  *-c*) case \"$AINECA_CONFIG\" in *bad.toml) echo 'no such key'; exit 1 ;; esac ;;\n"
        "esac\nexit 0\n",
    )
    body = "".join(f.group(0) for f in found if f)
    body = body.replace("/etc/", f"{etc}/")
    run = subprocess.run(
        [
            "/bin/sh",
            "-c",
            f"set -e\nVENV={bin_}/venv\nRUN=$VENV\nSPLIT_DONE={etc}/aineca-signer/.split\n"
            f"unreadable_signers=\n{body}split_signer_settings\nrestart_signers",
        ],
        env={"PATH": f"{bin_}:{os.environ['PATH']}", "LANGUAGE": "en"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert log.read_text() == "aineca-signer@good.service\n"
    assert "aineca-signer@bad.service is not restarted: it cannot read" in run.stderr
    assert "aineca-signer@none.service is not restarted" in run.stderr
    assert "no longer read " in run.stderr
    assert "AINECA_REDIS_URL AINECA_PUBLIC_URL" in run.stderr
    assert "secret" not in run.stderr
    assert "GUNICORN" not in run.stderr
    assert "AINECA_OFF" not in run.stderr
    assert "(store and setting): good database_url" in run.stderr, run.stderr
    # The settings are taken from aineca.toml once.
    assert (etc / "aineca-signer" / ".split").exists()


def _functions(*names: str) -> str:
    script = (DEBIAN / "postinst").read_text()
    found = [re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", script, re.S | re.M) for name in names]
    assert all(found)
    return "".join(f.group(0) for f in found if f)


def _build(
    tmp_path: Path, venv: Path, pip_status: int = 0, venv_status: int = 0, then: str = "switch_venv"
) -> subprocess.CompletedProcess[str]:
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    _stub(bin_ / "install", 'for last; do :; done\nmkdir -p "$last"\n')
    _stub(
        bin_ / "python3.13",
        f'[ {venv_status} -eq 0 ] || exit {venv_status}\nmkdir -p "$3/bin"\n'
        f'printf "#!/bin/sh\\nexit {pip_status}\\n" > "$3/bin/python"\n'
        'chmod +x "$3/bin/python"\n',
    )
    return subprocess.run(
        [
            "/bin/sh",
            "-c",
            f"set -e\nVENV={venv}\nRUN=$VENV\nSHARE={tmp_path}\n"
            f"{_functions('say', 'in_use', 'build_venv', 'switch_venv')}"
            f'build_venv\n{then}\necho "built $RUN"',
        ],
        env={"PATH": f"{bin_}:{os.environ['PATH']}", "LANGUAGE": "en"},
        capture_output=True,
        text=True,
        check=False,
    )


def _environments(venv: Path) -> set[str]:
    return {path.name for path in venv.parent.glob("venv-*") if not path.is_symlink()}


def test_postinst_builds_the_environment_beside_the_one_in_service(tmp_path: Path) -> None:
    """The services keep theirs until they restart; then it goes at the next upgrade."""
    venv = tmp_path / "opt" / "aineca" / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "built-in-place").write_text("")
    assert "built" in _build(tmp_path, venv).stdout
    first = str(venv.readlink())
    assert (venv / "bin" / "python").exists()
    assert _environments(venv) == {first, f"{first}-before"}
    assert (venv.parent / f"{first}-before" / "built-in-place").exists()
    assert "built" in _build(tmp_path, venv).stdout
    second = str(venv.readlink())
    assert _environments(venv) == {first, second}
    # A build that fails leaves the one in service, and nothing of its own.
    for failed in (_build(tmp_path, venv, pip_status=1), _build(tmp_path, venv, venv_status=1)):
        assert failed.returncode != 0
        assert "the one before stays in service" in failed.stderr
        assert "dpkg --configure -a" in failed.stderr
        assert str(venv.readlink()) == second
        assert _environments(venv) == {second}


def test_postinst_leaves_what_is_not_an_environment(tmp_path: Path) -> None:
    venv = tmp_path / "opt" / "aineca" / "venv"
    venv.parent.mkdir(parents=True)
    (venv.parent / "venv-zzzz.notes").write_text("")
    (venv.parent / "venv-zzzz-link").symlink_to(tmp_path)
    built = _build(tmp_path, venv)
    assert (built.returncode, "built" in built.stdout) == (0, True)
    assert (venv.parent / "venv-zzzz.notes").exists()
    assert (venv.parent / "venv-zzzz-link").is_symlink()


def test_postinst_keeps_an_environment_a_service_runs_from(tmp_path: Path) -> None:
    """After an interrupted upgrade the link may name one that nothing runs yet."""
    venv = tmp_path / "opt" / "aineca" / "venv"
    venv.parent.mkdir(parents=True)
    assert _build(tmp_path, venv).returncode == 0
    running = str(venv.readlink())
    assert _build(tmp_path, venv).returncode == 0
    with subprocess.Popen(
        ["/bin/sh", "-c", "sleep 60; :", str(venv.parent / running / "bin" / "python")]
    ) as service:
        try:
            assert _build(tmp_path, venv).returncode == 0
            assert running in _environments(venv)
        finally:
            service.kill()
    assert _build(tmp_path, venv).returncode == 0
    assert running not in _environments(venv)
    assert len(_environments(venv)) == 2


def _restart(  # noqa: PLR0917
    tmp_path: Path,
    status: int,
    before: str = "0.1.0",
    units: str = "aineca-web.service aineca-signer@issuing.service",
    unreadable: str = "",
    active: str = "",
) -> tuple[str, str]:
    """Run the configure steps around the restart, with systemctl stubbed.

    ``units`` are those listed as running; ``active`` those ``is-active`` finds.
    """
    bin_, venv, etc = tmp_path / "bin", tmp_path / "venv", tmp_path / "etc"
    (venv / "bin").mkdir(parents=True, exist_ok=True)
    bin_.mkdir(exist_ok=True)
    etc.mkdir(exist_ok=True)
    for store in ("issuing", "root"):
        (etc / f"{store}.toml").write_text("")
    log = tmp_path / "systemctl"
    log.write_text("")
    # When each unit last stopped: 100, or what a test wrote in since/<unit>.
    (tmp_path / "since").mkdir(exist_ok=True)
    _stub(
        bin_ / "systemctl",
        f'[ "$1" = show ] || echo "$*" >>{log}\n'
        f'[ "$1" = list-units ] && for unit in {units}; do '
        'echo "$unit loaded active running x"; done\n'
        'if [ "$1" = show ] && [ "$3" = ActiveState ]; then\n'
        f'  case " {active} " in *" $5 "*) echo active ;; *) echo inactive ;; esac; exit 0\n'
        "fi\n"
        'if [ "$1" = show ]; then\n'
        f'  cat "{tmp_path}/since/$5" 2>/dev/null || echo 100; exit 0\n'
        "fi\n"
        "exit 0\n",
    )
    _stub(bin_ / "runuser", 'shift 3\nexec "$@"\n')
    _stub(bin_ / "install", 'for last; do :; done\nmkdir -p "$last"\n')
    _stub(venv / "bin" / "aineca-manage", f"exit {status}\n")
    script = (DEBIAN / "postinst").read_text()
    settings = re.search(r"^SERVICES=.*?^START=\n", script, re.M | re.S)
    assert settings
    names = (
        "say",
        "schema_status",
        "stopped_since",
        "remembered",
        "startable",
        "stop_for_schema",
        "restart_or_wait_for_migrations",
    )
    functions = _functions(*names).replace("/etc/aineca-signer/", f"{etc}/")
    run = subprocess.run(
        [
            "/bin/sh",
            "-c",
            f"set -e\nVENV={venv}\nRUN={venv}\nunreadable_signers='{unreadable}'\n"
            + settings.group(0).replace("/run/aineca-package", str(tmp_path / "run"))
            + f"restart_signers() {{ echo signers >>{log}; }}\n{functions}"
            "schema_status\ncase $SCHEMA_STATUS in 3|4) stop_for_schema ;; esac\n"
            f"restart_or_wait_for_migrations '{before}'\necho done",
        ],
        env={"PATH": f"{bin_}:{os.environ['PATH']}", "LANGUAGE": "en"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert run.stdout == "done\n"
    return log.read_text(), run.stderr


def test_postinst_stops_the_services_while_migrations_wait(tmp_path: Path) -> None:
    calls, said = _restart(tmp_path, 3)
    assert "--state=active,activating,reloading" in calls
    assert "stop aineca-web.service aineca-signer@issuing.service" in calls
    assert "try-restart" not in calls
    assert "signers" not in calls
    assert (
        "Run: sudo aineca-manage db upgrade && sudo systemctl start aineca-web.service "
        "aineca-signer@issuing.service\n" in said
    )


def test_postinst_names_signers_that_would_not_start(tmp_path: Path) -> None:
    units = "aineca-web.service aineca-signer@issuing.service aineca-signer@root.service"
    (tmp_path / "x").mkdir()
    calls, said = _restart(tmp_path / "x", 3, units=units, unreadable="root")
    assert f"stop {units}" in calls
    assert "sudo systemctl start aineca-web.service aineca-signer@issuing.service\n" in said
    assert "aineca-signer@root.service is stopped: it cannot read" in said


def test_postinst_stops_the_services_on_a_later_schema(tmp_path: Path) -> None:
    """Going back to an earlier package: its code does not run on the newer tables."""
    calls, said = _restart(tmp_path, 4)
    assert "stop aineca-web.service aineca-signer@issuing.service" in calls
    assert "try-restart" not in calls
    assert "comes from a later version of AINECA" in said
    assert "db upgrade" not in said


def test_postinst_says_how_to_migrate_on_a_new_database(tmp_path: Path) -> None:
    calls, said = _restart(tmp_path, 3, before="", units="")
    assert "stop" not in calls
    assert (
        said
        == "AINECA: the database waits for its migrations. Run: sudo aineca-manage db upgrade\n"
    )


@pytest.mark.parametrize(
    ("status", "before", "word"), [(0, "0.1.0", False), (1, "0.1.0", True), (1, "", False)]
)
def test_postinst_restarts_the_services_otherwise(
    tmp_path: Path, status: int, before: str, word: bool
) -> None:
    """Up to date, or no database to ask: as before, saying so on an upgrade."""
    calls, said = _restart(tmp_path, status, before=before)
    assert "try-restart aineca-web.service aineca-mtls.service aineca-worker.service" in calls
    assert "signers" in calls
    assert "stop" not in calls
    assert ("could not be checked" in said) is word
    assert said == "" or word


def test_postinst_starts_again_what_it_stopped(tmp_path: Path) -> None:
    """Even when another installation comes between: nothing runs any more then."""
    _restart(tmp_path, 3)
    assert (tmp_path / "run" / "stopped-for-schema").read_text() == (
        "aineca-web.service=100\naineca-signer@issuing.service=100\n"
    )
    calls, said = _restart(tmp_path, 3, units="")
    assert "stop" not in calls
    assert "systemctl start aineca-web.service aineca-signer@issuing.service\n" in said
    calls, said = _restart(tmp_path, 0, units="")
    assert "start aineca-web.service\nstart aineca-signer@issuing.service\n" in calls
    assert "services started again: aineca-web.service aineca-signer@issuing.service" in said
    assert not (tmp_path / "run" / "stopped-for-schema").exists()
    calls, said = _restart(tmp_path, 0)
    assert "\nstart " not in calls
    assert not said


def test_postinst_starts_them_again_with_the_later_version(tmp_path: Path) -> None:
    _calls, said = _restart(tmp_path, 4)
    assert "Install that version again: it starts aineca-web.service" in said
    calls, _said = _restart(tmp_path, 0, units="")
    assert "start aineca-web.service\nstart aineca-signer@issuing.service\n" in calls


def test_postinst_names_a_signer_without_settings(tmp_path: Path) -> None:
    _calls, said = _restart(tmp_path, 3, units="aineca-web.service aineca-signer@edge.service")
    assert "aineca-signer@edge.service is stopped: /etc/aineca-signer/edge.toml is missing" in (
        said.replace(str(tmp_path / "etc") + "/", "/etc/aineca-signer/")
    )
    assert "systemctl start aineca-web.service\n" in said


def test_postinst_moves_the_link_only_when_told(tmp_path: Path) -> None:
    """The steps before the restart run the new environment; the services keep theirs."""
    venv = tmp_path / "opt" / "aineca" / "venv"
    venv.parent.mkdir(parents=True)
    assert _build(tmp_path, venv).returncode == 0
    current = venv.readlink()
    built = _build(tmp_path, venv, then=":")
    assert built.returncode == 0
    assert venv.readlink() == current
    new = built.stdout.split()[-1]
    assert new.startswith(f"{venv}-")
    assert Path(new).name != str(current)
    assert '\n    sync -f "$RUN"\n' in _functions("switch_venv")


def test_postinst_stops_before_the_link_moves() -> None:
    """Nothing runs the new code on the old schema, nor the old code in between."""
    script = (DEBIAN / "postinst").read_text()
    configure = script[script.index("    configure)") :]
    configure = configure[: configure.index(";;")]
    order = [
        configure.index(step)
        for step in (
            "build_venv",
            "setup_signer_role",
            "schema_status",
            "stop_for_schema",
            "switch_venv",
            'restart_or_wait_for_migrations "$2"',
        )
    ]
    assert order == sorted(order)
    # Before the link moves, every step runs the new environment.
    assert '"$VENV/bin/' not in script


def test_postinst_trusts_only_its_own_note(tmp_path: Path) -> None:
    """Only root writes it, and only names of AINECA's units are read from it."""
    run = tmp_path / "run"
    run.mkdir()
    (run / "stopped-for-schema").write_text(
        "debug-shell.service=100 aineca-web.service=100 poweroff.target=100\n"
        "aineca-signer@../x.service=100 aineca-mtls.service=1;reboot\n"
    )
    calls, said = _restart(tmp_path, 0, units="")
    assert "start aineca-web.service\n" in calls
    assert "debug-shell" not in calls + said
    assert "poweroff" not in calls + said
    assert not run.exists()
    # A link, or a directory where the note should be, is not followed.
    victim = tmp_path / "victim"
    victim.write_text("aineca-mtls.service=100\n")
    run.mkdir()
    (run / "stopped-for-schema").symlink_to(victim)
    calls, _said = _restart(tmp_path, 0, units="")
    assert "\nstart " not in calls
    assert victim.read_text() == "aineca-mtls.service=100\n"
    run.mkdir()
    (run / "stopped-for-schema").mkdir()
    _restart(tmp_path, 3)
    assert (run / "stopped-for-schema").read_text() == (
        "aineca-web.service=100\naineca-signer@issuing.service=100\n"
    )


def test_postinst_leaves_services_someone_started_since(tmp_path: Path) -> None:
    _restart(tmp_path, 3)
    calls, said = _restart(tmp_path, 0, units="", active="aineca-web.service")
    assert "\nstart " not in calls
    assert not said
    assert not (tmp_path / "run").exists()


def test_postinst_knows_the_environment_in_service_behind_a_link(tmp_path: Path) -> None:
    """/opt on a larger disk: the one in service is still the one in service."""
    (tmp_path / "disk" / "aineca").mkdir(parents=True)
    (tmp_path / "opt").symlink_to(tmp_path / "disk")
    venv = tmp_path / "opt" / "aineca" / "venv"
    assert _build(tmp_path, venv).returncode == 0
    in_service = str(venv.readlink())
    failed = _build(tmp_path, venv, pip_status=1)
    assert failed.returncode != 0
    assert (venv / "bin" / "python").exists()
    assert str(venv.readlink()) == in_service


@pytest.mark.parametrize("status", [0, 3])
def test_postinst_forgets_a_note_on_units_touched_since(tmp_path: Path, status: int) -> None:
    """Started, then stopped again on purpose: no longer the package's to start."""
    _restart(tmp_path, 3)
    (tmp_path / "since" / "aineca-signer@issuing.service").write_text("250\n")
    calls, said = _restart(tmp_path, status, units="")
    assert "start" not in calls.replace("try-restart", "")
    assert "aineca-signer@issuing.service" not in said
    if status == 0:
        assert not (tmp_path / "run").exists()


def test_postinst_checks_noted_signers_again(tmp_path: Path) -> None:
    _restart(tmp_path, 3)
    calls, said = _restart(tmp_path, 0, units="", unreadable="issuing")
    assert "start aineca-web.service\n" in calls
    assert "start aineca-signer@issuing.service" not in calls
    assert "aineca-signer@issuing.service is stopped: " in said


def test_postinst_names_what_stays_stopped_when_it_cannot_check(tmp_path: Path) -> None:
    _restart(tmp_path, 3)
    _calls, said = _restart(tmp_path, 1, units="")
    assert (
        "still stopped since an earlier upgrade: aineca-web.service "
        "aineca-signer@issuing.service" in said
    )


@pytest.mark.parametrize(("answer", "said"), [(0, False), (1, True)])
def test_postinst_says_when_a_signer_cannot_read_the_schema(
    tmp_path: Path, answer: int, said: bool
) -> None:
    """A role made by hand may lack the right: the signer would refuse to start."""
    bin_, venv, etc = tmp_path / "bin", tmp_path / "venv", tmp_path / "etc"
    for folder in (bin_, venv / "bin", etc):
        folder.mkdir(parents=True)
    (etc / "issuing.toml").write_text("")
    _stub(bin_ / "runuser", 'shift 3\nexec "$@"\n')
    _stub(
        venv / "bin" / "python",
        f'[ {answer} -eq 0 ] || echo "permission denied for table alembic_version"\n'
        f"exit {answer}\n",
    )
    function = _functions("say", "check_signers_read_schema").replace(
        "/etc/aineca-signer/", f"{etc}/"
    )
    run = subprocess.run(
        ["/bin/sh", "-c", f"set -e\nRUN={venv}\n{function}check_signers_read_schema\necho done"],
        env={"PATH": f"{bin_}:{os.environ['PATH']}", "LANGUAGE": "en"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert run.stdout == "done\n"
    message = (
        "aineca-signer@issuing cannot read the schema's version (permission denied for table "
        "alembic_version) and will refuse to start. Run: sudo aineca-manage db upgrade"
    )
    assert (message in run.stderr) is said


def test_the_pipeline_names_what_it_runs_by_digest() -> None:
    """A tag moved upstream must not change what the pipeline runs."""
    workflow = (DEBIAN.parents[1] / ".forgejo" / "workflows" / "ci.yml").read_text()
    images = re.findall(r"^\s*image:\s*(\S+)", workflow, re.MULTILINE)
    actions = re.findall(r"^\s*(?:-\s*)?uses:\s*(\S+)", workflow, re.MULTILINE)
    assert images
    assert actions
    # The short form "container: image" would escape the check above.
    assert not re.search(r"^[ \t]*container:[ \t]*[^ \t\n#]", workflow, re.MULTILINE)
    for image in images:
        assert re.fullmatch(r"[a-z0-9./-]+:[\w.-]+@sha256:[0-9a-f]{64}", image), image
    for action in actions:
        assert re.fullmatch(r"\S+@[0-9a-f]{40}", action), action


def _function(script: str, *names: str) -> str:
    found = [re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", script, re.S | re.M) for name in names]
    assert all(found)
    return "".join(f.group(0) for f in found if f)


def _make_secret_key(tmp_path: Path, python: str = "python3") -> subprocess.CompletedProcess[str]:
    body = _function((DEBIAN / "postinst").read_text(), "make_secret_key")
    body = body.replace("/etc/aineca/", f"{tmp_path}/").replace("python3.13", python)
    body = re.sub(r"\n\s*chown [^\n]*", "", body)
    return subprocess.run(
        ["/bin/sh", "-ec", f"{body}make_secret_key"],
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        check=False,
    )


def test_postinst_makes_the_secret_key_whole_or_not_at_all(tmp_path: Path) -> None:
    key = tmp_path / "secret_key"
    assert _make_secret_key(tmp_path, "false").returncode != 0
    assert list(tmp_path.iterdir()) == []
    key.write_text("")
    assert _make_secret_key(tmp_path).returncode == 0
    made = key.read_text()
    assert len(made.strip()) >= 64
    assert key.stat().st_mode & 0o777 == 0o640
    assert _make_secret_key(tmp_path).returncode == 0
    assert key.read_text() == made
    assert sorted(p.name for p in tmp_path.iterdir()) == ["secret_key"]


@pytest.mark.parametrize(("language", "words"), [("en", "kept, since"), ("fr", "conservés, car")])
def test_purge_says_which_keys_stay(tmp_path: Path, language: str, words: str) -> None:
    body = _function((DEBIAN / "postrm").read_text(), "say", "tell_what_stays")
    body = body.replace("/var/lib/", f"{tmp_path}/").replace("/etc/aineca/", f"{tmp_path}/")
    run = ["/bin/sh", "-ec", f"{body}tell_what_stays"]
    env = {"PATH": os.environ["PATH"], "LANGUAGE": language}
    quiet = subprocess.run(run, env=env, capture_output=True, text=True, check=True)
    assert not quiet.stderr
    # Empty, as the package made them: removed without a word.
    for name in ("aineca-signer", "credentials"):
        (tmp_path / name).mkdir()
    quiet = subprocess.run(run, env=env, capture_output=True, text=True, check=True)
    assert not quiet.stderr
    assert not (tmp_path / "aineca-signer").exists()
    for name in ("aineca-signer", "credentials"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "kept").write_text("")
    told = subprocess.run(run, env=env, capture_output=True, text=True, check=True).stderr
    assert words in told
    assert f"{tmp_path}/aineca-signer {tmp_path}/credentials." in told


# Imported directly as part of a declared framework's own interface, which
# that framework will not drop: Flask's for the first three, flask-smorest's
# for marshmallow. Anything else imported must be declared.
FRAMEWORK_PARTS = {"click": "flask", "markupsafe": "flask", "werkzeug": "flask"}
FRAMEWORK_PARTS |= {"marshmallow": "flask-smorest"}


def test_every_imported_package_is_declared() -> None:
    """A package that only comes with another breaks AINECA when it leaves."""
    root = Path(__file__).resolve().parents[2]
    project = tomllib.loads((root / "pyproject.toml").read_text())["project"]
    declared = {_distribution(line) for line in project["dependencies"]}
    owners = packages_distributions()
    for path in (root / "src" / "aineca").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            else:
                continue
            for name in names:
                top = name.split(".")[0]
                if top in sys.stdlib_module_names or top in {"aineca", "_typeshed"}:
                    continue
                if FRAMEWORK_PARTS.get(top) in declared:
                    continue
                found = {_distribution(owner) for owner in owners.get(top, [])}
                assert found & declared, f"{path.relative_to(root)}: {top} is not declared"


def _distribution(requirement: str) -> str:
    return re.split(r"[<>=\[ ;]", requirement, maxsplit=1)[0].lower().replace("_", "-")


@pytest.mark.skipif(shutil.which("systemd-analyze") is None, reason="needs systemd-analyze")
def test_the_systemd_units_are_valid(tmp_path: Path) -> None:
    """systemd finds nothing to say, with stand-ins for the programs the package installs."""
    stand_in = shutil.which("true")
    assert stand_in
    for unit in (DEBIAN / "systemd").iterdir():
        text = re.sub(
            r"/opt/aineca/venv/bin/[\w-]+|/usr/bin/aineca-[\w-]+", stand_in, unit.read_text()
        )
        # The signer's template, as the unit of one store.
        (tmp_path / unit.name.replace("@.", "@issuing.")).write_text(text)
    result = subprocess.run(
        ["systemd-analyze", "verify", "--man=no", *sorted(str(p) for p in tmp_path.iterdir())],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout + result.stderr == ""
