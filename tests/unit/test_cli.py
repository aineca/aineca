# SPDX-License-Identifier: GPL-3.0-or-later
"""The command-line tools: help with examples in English and French, completion."""

from __future__ import annotations

import argparse
import os
import shlex
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import click
import pytest
from click.testing import CliRunner
from flask import Flask

from aineca import clitext, completion, manage
from aineca.jobs import worker
from aineca.signer import main as signer

ROOT = Path(__file__).resolve().parents[2]


# Examples ----------------------------------------------------------------------------


def _argparse_parsers(
    parser: argparse.ArgumentParser, path: tuple[str, ...] = ()
) -> Iterator[tuple[tuple[str, ...], argparse.ArgumentParser]]:
    yield path, parser
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, sub in action.choices.items():
                yield from _argparse_parsers(sub, (*path, name))


def _click_commands(
    command: click.Command, path: tuple[str, ...] = ()
) -> Iterator[tuple[tuple[str, ...], click.Command]]:
    yield path, command
    if isinstance(command, click.Group):
        ctx = click.Context(command)
        for name in command.list_commands(ctx):
            sub = command.get_command(ctx, name)
            assert sub is not None
            yield from _click_commands(sub, (*path, name))


def _words(command_line: str, program: str) -> list[str]:
    """The arguments of an example, after its environment assignments."""
    words = shlex.split(command_line)
    while "=" in words[0] and words[0].split("=")[0].isupper():
        words.pop(0)
    assert words[0] == program, command_line
    return words[1:]


ARGPARSE_PROGRAMS = [(signer.PROG, signer.parser), (worker.PROG, worker.parser)]


@pytest.mark.parametrize(("program", "build"), ARGPARSE_PROGRAMS)
def test_every_argparse_subcommand_has_examples_that_parse(
    program: str, build: type[argparse.ArgumentParser]
) -> None:
    top = build()
    for path, parser in _argparse_parsers(top):
        examples = getattr(parser, "examples", ())
        assert examples, f"{program} {' '.join(path)} has no example"
        assert "--help" in [o for a in parser._actions for o in a.option_strings]
        for text, command_line in examples:
            assert text.strip()
            words = _words(command_line, program)
            if "--help" in words:
                assert set(path) <= set(words), command_line
            else:
                args = top.parse_args(words)  # exits on a bad example
                if path:
                    assert args.command == path[0], command_line


def test_every_manage_subcommand_has_examples_that_parse() -> None:
    commands = list(_click_commands(manage.cli))
    assert {" ".join(p) for p, _ in commands} >= {
        "db upgrade",
        "db current",
        "db grant-signer",
        "audit status",
        "audit verify",
        "audit checkpoint",
        "user list",
        "user create",
        "user reset",
        "user update",
    }
    for path, command in commands:
        examples = getattr(command, "examples", ())
        assert examples, f"aineca-manage {' '.join(path)} has no example"
        for text, command_line in examples:
            assert text.strip()
            words = _words(command_line, manage.PROG)
            assert words[: len(path)] == list(path), command_line
            target: click.Command = manage.cli
            ctx = click.Context(manage.cli)
            while isinstance(target, click.Group) and words and not words[0].startswith("-"):
                found = target.get_command(ctx, words.pop(0))
                assert found is not None, command_line
                target = found
            if "--help" not in words:
                target.make_context(target.name, words)  # raises on a bad example


def _help(argv: list[str], capsys: pytest.CaptureFixture[str]) -> str:
    with pytest.raises(SystemExit) as stopped:
        signer.main(argv)
    assert stopped.value.code == 0
    return capsys.readouterr().out


@pytest.mark.parametrize(
    ("language", "expected"),
    [
        ("en", ["examples:", "show this help message and exit", "A P-384 root key:"]),
        ("fr", ["exemples :", "afficher ce message d'aide", "Une clé racine P-384 :"]),
    ],
)
def test_signer_help_follows_the_locale(
    language: str,
    expected: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("LANGUAGE", language)
    text = _help(["generate-key", "--help"], capsys)
    for part in expected:
        assert part in text
    assert "aineca-signer generate-key root-p384 root-p384-2026 ec-p384" in text


def test_long_examples_are_wrapped(capsys: pytest.CaptureFixture[str]) -> None:
    text = _help(["sign-subordinate", "--help"], capsys)
    assert "aineca-signer sign-subordinate root-p384 root-p384-2026 \\\n" in text
    assert max(len(line) for line in text.splitlines()) <= 100


def test_manage_help_text(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    for language, expected in (
        ("en", ["Usage: aineca-manage user create [OPTIONS] USERNAME", "Examples:"]),
        ("fr", ["Utilisation : aineca-manage user create [OPTIONS] UTILISATEUR", "Exemples :"]),
    ):
        monkeypatch.setenv("LANGUAGE", language)
        clitext.setup()
        result = runner.invoke(manage.cli, ["user", "create", "--help"], prog_name=manage.PROG)
        assert result.exit_code == 0
        for part in expected:
            assert part in result.output
        assert "aineca-manage user create max --role admin" in result.output
    result = runner.invoke(manage.cli, ["user", "create", "x", "--role", "boss"], prog_name="m")
    assert result.exit_code == 2
    assert "n'est pas l'un de" in result.output


def test_worker_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        worker.main(["--help"])
    assert "AINECA_CONFIG=/etc/aineca/staging.toml aineca-worker" in capsys.readouterr().out


def test_help_is_restored_after_rendering(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LANGUAGE", "fr")
    clitext.setup()
    CliRunner().invoke(manage.cli, ["db", "--help"])
    assert manage.cli.help == "Manage AINECA: database schema, audit chain and accounts."
    command = manage.cli.get_command(click.Context(manage.cli), "db")
    assert command is not None
    assert command.help == "Database schema migrations (Alembic)."


def test_command_lines() -> None:
    assert clitext.command_lines("prog a b") == ["prog a b"]
    lines = clitext.command_lines("prog " + " ".join(f"--opt{i} value{i}" for i in range(12)))
    assert all(line.endswith(" \\") for line in lines[:-1])
    assert all(len(line) <= 76 for line in lines)
    assert " ".join(line.rstrip(" \\").strip() for line in lines).startswith("prog --opt0")


# Completion values -------------------------------------------------------------------


@pytest.fixture
def stores(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Two software stores, one with a key file, in a configuration file."""
    issuing = tmp_path / "issuing"
    issuing.mkdir(mode=0o700)
    (issuing / "keystore.json").write_text("{}")
    key = '{"key_id": "7a92", "label": "issuing-p384", "algorithm": "ec-p384"}'
    (issuing / "7a92.key").write_text(key)
    (issuing / "broken.key").write_text("not json")
    config = tmp_path / "aineca.toml"
    config.write_text(
        f'[keystores.issuing]\nbackend = "software"\ndirectory = "{issuing}"\n'
        f'[keystores.root-p384]\nbackend = "software"\ndirectory = "{tmp_path / "root"}"\n'
    )
    monkeypatch.setenv("AINECA_CONFIG", str(config))
    return tmp_path


def test_signer_completes_stores_and_keys(stores: Path, capsys: pytest.CaptureFixture[str]) -> None:
    del stores
    assert signer.main(["__complete", "stores"]) == 0
    assert capsys.readouterr().out == "issuing\nroot-p384\n"
    assert signer.main(["__complete", "keys", "issuing"]) == 0
    assert capsys.readouterr().out == "7a92\nissuing-p384\n"
    for argv in (["keys", "root-p384"], ["keys", "unknown"], ["keys"], ["nothing"], []):
        assert signer.main(["__complete", *argv]) == 0
        assert capsys.readouterr().out == ""


def test_signer_completion_is_silent_on_a_bad_configuration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "aineca.toml"
    config.write_text("this is not toml = [")
    monkeypatch.setenv("AINECA_CONFIG", str(config))
    assert signer.main(["__complete", "stores"]) == 0
    assert capsys.readouterr() == ("", "")


def test_manage_completes_user_names(
    db_app: Flask, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    result = db_app.test_cli_runner().invoke(args=["user", "create", "zoe", "--role", "ra"])
    assert result.exit_code == 0, result.output
    db_app.test_cli_runner().invoke(args=["user", "create", "alice"])
    for key in ("DATABASE_URL", "REDIS_URL"):
        monkeypatch.setenv(f"AINECA_{key}", db_app.config[key])
    monkeypatch.setenv("AINECA_SECRET_KEY", "x" * 32)
    assert manage.main(["__complete", "users"]) == 0
    assert capsys.readouterr().out == "alice\nzoe\n"
    assert manage.main(["__complete", "roles"]) == 0
    assert capsys.readouterr().out == ""


def test_manage_completion_is_silent_without_a_database(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert manage.main(["__complete", "users"]) == 0
    assert capsys.readouterr() == ("", "")


# Completion scripts ------------------------------------------------------------------


@pytest.fixture(scope="module")
def scripts(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The scripts, generated as the package build does."""
    directory = tmp_path_factory.mktemp("share")
    completion.main([str(directory)])
    return directory


def test_scripts_cover_every_subcommand_and_option(scripts: Path) -> None:
    programs = completion.programs()
    assert [p.name for p in programs] == ["aineca-signer", "aineca-manage", "aineca-worker"]
    for program in programs:
        bash = (scripts / "bash-completion" / "completions" / program.name).read_text()
        zsh = (scripts / "zsh" / "vendor-completions" / f"_{program.name}").read_text()
        assert zsh.startswith(f"#compdef {program.name}\n")
        assert f"complete -F _{program.name.replace('-', '_')} {program.name}\n" in bash
        for path, command in program.walk():
            assert command.help, f"{program.name} {' '.join(path)} has no help"
            for name in command.subcommands:
                assert name in bash
                assert f"'{name}:" in zsh
            for option in command.options:
                for flag in option.flags:
                    assert flag in bash
                    assert flag in zsh


def test_bash_script_syntax(scripts: Path) -> None:
    for script in (scripts / "bash-completion" / "completions").iterdir():
        subprocess.run(["bash", "-n", str(script)], check=True)


@pytest.fixture
def fake_programs(tmp_path: Path) -> Path:
    """Stand-ins for the commands that answer __complete."""
    directory = tmp_path / "bin"
    directory.mkdir()
    answers = {
        "aineca-signer": 'case "$2" in stores) printf "issuing\\nroot-p384\\n";; '
        'keys) [ "$3" = issuing ] && printf "7a92\\nissuing-p384\\n";; esac',
        "aineca-manage": '[ "$2" = users ] && printf "alice\\nzoe\\n"',
    }
    for name, body in answers.items():
        script = directory / name
        script.write_text(f'#!/bin/sh\n[ "$1" = __complete ] || exit 1\n{body}\nexit 0\n')
        script.chmod(0o755)
    return directory


CASES = [
    ("aineca-signer ", {"serve", "generate-key", "sign-subordinate"}),
    ("aineca-signer gen", {"generate-key"}),
    ("aineca-signer generate-key ", {"issuing", "root-p384"}),
    ("aineca-signer generate-key issuing label ec", {"ec-p384", "ec-p521"}),
    ("aineca-signer destroy-key issuing ", {"7a92", "issuing-p384"}),
    ("aineca-signer --audit-log events.jsonl list-keys r", {"root-p384"}),
    ("aineca-signer create-root issuing k --y", {"--years"}),
    ("aineca-manage user ", {"create", "list", "reset", "update"}),
    ("aineca-manage user update ", {"alice", "zoe"}),
    ("aineca-manage user create bob --role ", {"admin", "auditor", "ca", "ra"}),
    ("aineca-worker --", {"--help"}),
]


def _bash_complete(scripts: Path, line: str, path: str) -> set[str]:
    words = line.split(" ")
    program = words[0]
    script = scripts / "bash-completion" / "completions" / program
    driver = (
        f"source {shlex.quote(str(script))}\n"
        f"COMP_WORDS=({' '.join(shlex.quote(w) for w in words)})\n"
        f"COMP_CWORD={len(words) - 1}\n"
        f"_{program.replace('-', '_')}\n"
        'printf "%s\\n" "${COMPREPLY[@]}"\n'
    )
    result = subprocess.run(
        ["bash", "-c", driver],
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "PATH": path},
    )
    return {value for value in result.stdout.splitlines() if value}


@pytest.mark.parametrize(("line", "expected"), CASES)
def test_bash_completion(scripts: Path, fake_programs: Path, line: str, expected: set[str]) -> None:
    path = f"{fake_programs}:{os.environ['PATH']}"
    assert _bash_complete(scripts, line, path) >= expected


def test_bash_completes_files(scripts: Path, fake_programs: Path, tmp_path: Path) -> None:
    (tmp_path / "root-p384.pem").write_text("")
    line = f"aineca-signer create-root root-p384 k --out {tmp_path}/root"
    assert _bash_complete(scripts, line, f"{fake_programs}:{os.environ['PATH']}") == {
        f"{tmp_path}/root-p384.pem"
    }


def _zsh() -> str:
    found = os.environ.get("TEST_ZSH") or shutil.which("zsh")
    if not found:
        if os.environ.get("TEST_REQUIRE_SERVICES") == "1":
            pytest.fail("zsh is required in CI to test the zsh completion")
        pytest.skip("zsh is not installed")
    return found


@pytest.mark.parametrize(
    ("language", "description"),
    [("en", "Generate a key in a store"), ("fr", "Générer une clé dans un magasin")],
)
def test_zsh_completion(
    scripts: Path, fake_programs: Path, tmp_path: Path, language: str, description: str
) -> None:
    zsh = _zsh()
    env = {
        **os.environ,
        "PATH": f"{fake_programs}:{os.environ['PATH']}",
        "LANGUAGE": language,
        "LC_ALL": "C.UTF-8",
        "TMPDIR": str(tmp_path),
        "ZSH_CAPTURE_SHELL": zsh,
    }
    directory = scripts / "zsh" / "vendor-completions"

    def complete(line: str) -> list[str]:
        result = subprocess.run(
            [zsh, "-f", str(ROOT / "tests" / "zsh_capture.zsh"), str(directory), line],
            capture_output=True,
            text=True,
            check=True,
            env=env,
            timeout=60,
        )
        return result.stdout.splitlines()

    assert f"generate-key | {description}" in complete("aineca-signer gen")
    for line, expected in CASES:
        offered = {entry.split(" | ")[0] for entry in complete(line)}
        assert offered >= expected, line
