# SPDX-License-Identifier: GPL-3.0-or-later
"""Bash and zsh completion for AINECA's commands, generated from their parsers.

The scripts are generated when the package is built, so they always match the
commands: subcommands, options, choices and files come from the argparse and
click parsers. Values that depend on the installation (key store names, key
names, user names) are asked of the command itself at completion time, with
``<command> __complete <kind> [<argument>...]``, which prints nothing when it
cannot read them. zsh shows the descriptions in English or French, after the
locale.

Run ``python -m aineca.completion <directory>`` to write
``<directory>/bash-completion/completions/<command>`` and
``<directory>/zsh/vendor-completions/_<command>``; the Debian package uses
``/usr/share`` as the directory.
"""

from __future__ import annotations

import argparse
import gettext
import inspect
import re
import sys
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import click

from aineca import clitext

LANGUAGES = ("en", "fr")


@dataclass
class Option:
    """An option: its flags, and how to complete its value if it takes one."""

    flags: list[str]
    help: str
    takes_value: bool
    complete: str = ""  # "", "file", "=choice choice", or "@kind"
    metavar: str = ""
    repeat: bool = False


@dataclass
class Positional:
    """A positional argument."""

    name: str
    help: str
    complete: str = ""
    many: bool = False


@dataclass
class Command:
    """A command or subcommand, with English help (gettext message ids)."""

    name: str
    help: str
    options: list[Option] = field(default_factory=list)
    positionals: list[Positional] = field(default_factory=list)
    subcommands: dict[str, Command] = field(default_factory=dict)

    def walk(self, path: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], Command]]:
        """Every command under this one, this one first.

        Args:
            path: The subcommand names leading here.

        Yields:
            ``(path, command)`` pairs.
        """
        yield path, self
        for name, sub in self.subcommands.items():
            yield from sub.walk((*path, name))


# Models ------------------------------------------------------------------------------


def _kind(declared: str, choices: Sequence[object] | None) -> str:
    if declared in ("", "file"):
        if choices:
            return "=" + " ".join(str(c) for c in choices)
        return declared
    return f"@{declared}"


def _argparse_help(action: argparse.Action) -> str:
    return "" if action.help in (None, argparse.SUPPRESS) else str(action.help)


def from_argparse(parser: argparse.ArgumentParser, name: str, text: str = "") -> Command:
    """Describe an argparse parser.

    Args:
        parser: The parser, built with English help.
        name: The command's name.
        text: Its help, if the parser has no description.

    Returns:
        The command.
    """
    command = Command(name, text or parser.description or "")
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            helps = {a.dest: _argparse_help(a) for a in action._choices_actions}
            for sub_name, sub in action.choices.items():
                command.subcommands[sub_name] = from_argparse(
                    sub, sub_name, helps.get(sub_name, "")
                )
            continue
        declared = getattr(action, "complete", "")
        if action.option_strings:
            command.options.append(
                Option(
                    flags=list(action.option_strings),
                    help=_argparse_help(action),
                    takes_value=action.nargs != 0,
                    complete=_kind(declared, action.choices),  # type: ignore[arg-type]
                    metavar=str(action.metavar or action.dest.upper()),
                    repeat=isinstance(action, argparse._AppendAction),
                )
            )
        else:
            command.positionals.append(
                Positional(
                    name=str(action.dest),
                    help=_argparse_help(action),
                    complete=_kind(declared, action.choices),  # type: ignore[arg-type]
                    many=action.nargs in ("*", "+", argparse.REMAINDER),
                )
            )
    return command


def _click_kind(param: click.Parameter) -> str:
    declared = getattr(param, "complete", "")
    if isinstance(param.type, click.Choice):
        return _kind(declared, list(param.type.choices))
    if not declared and isinstance(param.type, click.Path | click.File):
        return "file"
    return _kind(declared, None)


def from_click(command: click.Command, name: str) -> Command:
    """Describe a click command or group.

    Args:
        command: The command, whose help texts are English message ids.
        name: Its name.

    Returns:
        The command.
    """
    ctx = click.Context(command, info_name=name)
    model = Command(name, inspect.cleandoc(command.help or ""))
    for param in command.get_params(ctx):
        if isinstance(param, click.Option):
            text = inspect.cleandoc(param.help or "")
            kind = _click_kind(param)
            if param.is_flag or param.count:
                model.options.append(Option(param.opts, text, takes_value=False))
                if param.secondary_opts:
                    model.options.append(Option(param.secondary_opts, text, takes_value=False))
            else:
                model.options.append(
                    Option(
                        param.opts,
                        text,
                        takes_value=True,
                        complete=kind,
                        metavar=param.make_metavar(ctx),
                        repeat=param.multiple,
                    )
                )
        elif isinstance(param, click.Argument):
            model.positionals.append(
                Positional(
                    name=str(param.name),
                    help=str(param.name),
                    complete=_click_kind(param),
                    many=param.nargs == -1,
                )
            )
    if isinstance(command, click.Group):
        for sub_name in command.list_commands(ctx):
            sub = command.get_command(ctx, sub_name)
            if sub is not None and not sub.hidden:
                model.subcommands[sub_name] = from_click(sub, sub_name)
    return model


def programs() -> list[Command]:
    """AINECA's commands, with English help.

    Returns:
        ``aineca-signer``, ``aineca-manage`` and ``aineca-worker``.
    """
    from aineca import manage  # noqa: PLC0415
    from aineca.jobs import worker  # noqa: PLC0415
    from aineca.signer import main as signer  # noqa: PLC0415

    with clitext.language("en"):
        return [
            from_argparse(signer.parser(), signer.PROG),
            from_click(manage.cli, manage.PROG),
            from_argparse(worker.parser(), worker.PROG),
        ]


# Text --------------------------------------------------------------------------------


def _translator(code: str) -> Callable[[str], str]:
    if code == "en":
        return lambda text: text
    catalogue = gettext.translation(clitext.DOMAIN, clitext.LOCALE_DIR, languages=[code])
    return lambda text: catalogue.gettext(text) if text else text


def _summary(text: str) -> str:
    """The first sentence of a help text, without its final full stop."""
    first = re.split(r"(?<=[.;])\s", " ".join(text.split()), maxsplit=1)[0]
    return first.rstrip(".;: ")


def _expand(text: str, option: Option) -> str:
    """Expand argparse's ``%(choices)s``-style placeholders."""
    if "%(" not in text:
        return text
    choices = option.complete[1:].replace(" ", ", ") if option.complete.startswith("=") else ""
    try:
        return text % {"choices": choices, "default": "", "metavar": option.metavar}
    except (KeyError, ValueError, TypeError):
        return text


def _function(program: str, *parts: str) -> str:
    return "_" + "__".join(re.sub(r"\W", "_", p) for p in (program, *parts))


# bash --------------------------------------------------------------------------------


def _bash_quote(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def bash(program: Command) -> str:
    """The bash completion script of a command.

    Args:
        program: The command.

    Returns:
        The script, for ``/usr/share/bash-completion/completions``.
    """
    fn = _function(program.name)
    data: list[str] = []
    for path, command in program.walk():
        key = ":" + " ".join(path)  # bash refuses an empty key
        flags = [f for o in command.options for f in o.flags]
        valued = [f for o in command.options if o.takes_value for f in o.flags]
        data.append(f"    subs[{_bash_quote(key)}]={_bash_quote(' '.join(command.subcommands))}")
        data.append(f"    opts[{_bash_quote(key)}]={_bash_quote(' '.join(flags))}")
        data.append(f"    valued[{_bash_quote(key)}]={_bash_quote(' '.join(valued))}")
        for option in command.options:
            if option.complete:
                for flag in option.flags:
                    data.append(
                        f"    kinds[{_bash_quote(f'{key} {flag}')}]={_bash_quote(option.complete)}"
                    )
        for index, positional in enumerate(command.positionals):
            slot = "*" if positional.many else str(index)
            if positional.complete:
                data.append(
                    f"    kinds[{_bash_quote(f'{key}#{slot}')}]={_bash_quote(positional.complete)}"
                )
    body = "\n".join(data)
    return f"""# SPDX-License-Identifier: GPL-3.0-or-later
# bash completion for {program.name}, generated by aineca.completion from its
# parser. Do not edit: rebuild the package instead.

{fn}() {{
    local cur=${{COMP_WORDS[COMP_CWORD]}} prev=${{COMP_WORDS[COMP_CWORD-1]}}
    local -A subs opts valued kinds
{body}
    local path=: word expect="" i
    local -a args=()
    for ((i = 1; i < COMP_CWORD; i++)); do
        word=${{COMP_WORDS[i]}}
        if [[ -n $expect ]]; then
            expect=""
        elif [[ $word == -* ]]; then
            [[ $word != *=* && " ${{valued[$path]}} " == *" $word "* ]] && expect=1
        elif [[ ${{#args[@]}} -eq 0 && " ${{subs[$path]}} " == *" $word "* ]]; then
            [[ $path == : ]] && path=:$word || path="$path $word"
        else
            args+=("$word")
        fi
    done
    local kind
    if [[ -n $expect ]]; then
        kind=${{kinds["$path $prev"]}}
    elif [[ $cur == -* ]]; then
        mapfile -t COMPREPLY < <(compgen -W "${{opts[$path]}}" -- "$cur")
        return
    elif [[ -n ${{subs[$path]}} && ${{#args[@]}} -eq 0 ]]; then
        mapfile -t COMPREPLY < <(compgen -W "${{subs[$path]}}" -- "$cur")
        return
    else
        kind=${{kinds["$path#${{#args[@]}}"]-${{kinds["$path#*"]}}}}
    fi
    case $kind in
        file)
            compopt -o filenames 2>/dev/null
            mapfile -t COMPREPLY < <(compgen -f -- "$cur")
            ;;
        =*)
            mapfile -t COMPREPLY < <(compgen -W "${{kind#=}}" -- "$cur")
            ;;
        @*)
            local values
            values=$("${{COMP_WORDS[0]}}" __complete "${{kind#@}}" "${{args[@]}}" 2>/dev/null)
            local IFS=$'\\n'
            mapfile -t COMPREPLY < <(compgen -W "$values" -- "$cur")
            ;;
    esac
}}
complete -F {fn} {program.name}
"""


# zsh ---------------------------------------------------------------------------------


def _zsh_quote(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def _zsh_bracket(text: str) -> str:
    return text.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")


def _zsh_message(text: str) -> str:
    return text.replace("\\", "\\\\").replace(":", "\\:")


def _zsh_action(kind: str) -> str:
    if kind == "file":
        return "_files"
    if kind.startswith("="):
        return "(" + kind[1:] + ")"
    if kind.startswith("@"):
        return f"->{kind[1:]}"
    return " "


def _zsh_command(
    program: str, path: tuple[str, ...], command: Command, code: str, tr: Callable[[str], str]
) -> str:
    specs: list[str] = []
    for option in command.options:
        text = _zsh_bracket(_summary(_expand(tr(option.help), option)))
        names = option.flags
        exclusive = f"({' '.join(names)})" if len(names) > 1 and not option.repeat else ""
        star = "*" if option.repeat else ""
        for flag in names:
            if option.takes_value:
                suffix = "=" if flag.startswith("--") else "+"
                metavar = _zsh_message(option.metavar or "VALUE")
                action = _zsh_action(option.complete)
                spec = f"{star}{exclusive}{flag}{suffix}[{text}]:{metavar}:{action}"
            else:
                spec = f"{star}{exclusive}{flag}[{text}]"
            specs.append(_zsh_quote(spec))
    states: list[str] = []
    if command.subcommands:
        specs += [_zsh_quote(f"1:{_zsh_message(tr('command'))}:->command"), "'*::arg:->args'"]
    else:
        for index, positional in enumerate(command.positionals, start=1):
            slot = "*" if positional.many else str(index)
            message = _zsh_message(_summary(tr(positional.help)) or positional.name)
            specs.append(_zsh_quote(f"{slot}:{message}:{_zsh_action(positional.complete)}"))
            if positional.complete.startswith("@"):
                states.append(positional.complete[1:])
    fn = _function(program, code, *path)
    lines = [f"{fn}() {{", "    local curcontext=$curcontext state state_descr line ret=1"]
    lines.append("    typeset -A opt_args")
    lines.append("    _arguments -s -S -C \\")
    lines += [f"        {spec} \\" for spec in specs]
    lines.append("        && ret=0")
    lines.append("    case $state in")
    if command.subcommands:
        items = " ".join(
            _zsh_quote(f"{name.replace(':', chr(92) + ':')}:{_summary(tr(sub.help))}")
            for name, sub in command.subcommands.items()
        )
        lines.append("        command)")
        lines.append(f"            local -a commands=({items})")
        lines.append(
            f"            _describe -t commands {_zsh_quote(tr('command'))} commands && ret=0"
        )
        lines.append("            ;;")
        lines.append("        args)")
        lines.append("            curcontext=${curcontext%:*:*}:" + program + "-$line[1]:")
        lines.append("            case $line[1] in")
        for name in command.subcommands:
            sub_fn = _function(program, code, *path, name)
            lines.append(f"                {_zsh_quote(name)}) {sub_fn} && ret=0 ;;")
        lines.append("            esac")
        lines.append("            ;;")
    for kind in dict.fromkeys(states):
        lines.append(f"        {kind}) {_function(program)}_values {kind} $line && ret=0 ;;")
    lines += ["    esac", "    return ret", "}"]
    return "\n".join(lines)


def zsh(program: Command) -> str:
    """The zsh completion script of a command, in English and French.

    Args:
        program: The command.

    Returns:
        The script, for ``/usr/share/zsh/vendor-completions``.
    """
    fn = _function(program.name)
    parts = [
        f"#compdef {program.name}",
        "# SPDX-License-Identifier: GPL-3.0-or-later",
        f"# zsh completion for {program.name}, generated by aineca.completion from its",
        "# parser. Do not edit: rebuild the package instead.",
        "",
        f"{fn}_values() {{",
        "    local -a values",
        '    values=(${(f)"$(_call_program values $_aineca_command __complete "$@" 2>/dev/null)"})',
        "    compadd -a values",
        "}",
    ]
    for code in LANGUAGES:
        tr = _translator(code)
        parts += [""]
        parts += [
            _zsh_command(program.name, path, command, code, tr) for path, command in program.walk()
        ]
    parts += [
        "",
        f"{fn}() {{",
        "    local _aineca_command=$words[1]",
        "    local language=${LANGUAGE:-${LC_ALL:-${LC_MESSAGES:-$LANG}}}",
        "    case ${language%%:*} in",
        f"        fr*) {_function(program.name, 'fr')} ;;",
        f"        *) {_function(program.name, 'en')} ;;",
        "    esac",
        "}",
        "",
        f'{fn} "$@"',
        "",
    ]
    return "\n".join(parts)


# Files -------------------------------------------------------------------------------


def write(directory: Path) -> list[Path]:
    """Write the bash and zsh scripts of every command.

    Args:
        directory: Where to write, such as ``/usr/share``.

    Returns:
        The files written.
    """
    written = []
    for program in programs():
        for path, text in (
            (directory / "bash-completion" / "completions" / program.name, bash(program)),
            (directory / "zsh" / "vendor-completions" / f"_{program.name}", zsh(program)),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            written.append(path)
    return written


def main(argv: Sequence[str] | None = None) -> None:
    """Write the scripts into the directory given on the command line.

    Args:
        argv: Command-line arguments; defaults to ``sys.argv``.
    """
    parser = argparse.ArgumentParser(
        prog="python -m aineca.completion",
        description="Write bash and zsh completion for AINECA's commands.",
    )
    parser.add_argument("directory", type=Path, help="such as /usr/share")
    for path in write(parser.parse_args(argv).directory):
        sys.stdout.write(f"{path}\n")


if __name__ == "__main__":
    main()
