# SPDX-License-Identifier: GPL-3.0-or-later
"""Help and messages of the command-line tools: translated by locale, with real examples.

The commands (``aineca-signer``, ``aineca-manage``, ``aineca-worker``) write
their help, refusals and results in the language of the environment
(``LANGUAGE``, ``LC_ALL``, ``LC_MESSAGES``, ``LANG``), English or French,
using the same catalogues as the web pages
through the standard library's ``gettext``. Binding the catalogue to the
default domain also translates argparse's and click's own words (usage,
options, errors); their strings are listed below so that they are extracted
into the catalogues.

Every command and subcommand carries examples: a sentence saying what it does
(translated) and the command line itself (never translated). A unit test
checks that each subcommand has one and that each one parses.
"""

from __future__ import annotations

import argparse
import contextlib
import gettext
import inspect
import re
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any, Final

import click
from flask.cli import AppGroup

LOCALE_DIR: Final = Path(__file__).resolve().parent / "translations"
DOMAIN: Final = "messages"

# A sentence (translatable) and a command line (as typed).
Example = tuple[str, str]


def setup() -> None:
    """Translate the command-line tools by locale; call before parsing."""
    gettext.bindtextdomain(DOMAIN, str(LOCALE_DIR))
    gettext.textdomain(DOMAIN)


_forced: gettext.NullTranslations | None = None


@contextlib.contextmanager
def language(code: str) -> Iterator[None]:
    """Translate in a given language, whatever the locale (for generators).

    Args:
        code: ``en`` or ``fr``.

    Yields:
        Nothing.
    """
    global _forced  # noqa: PLW0603 (one switch for the whole program)
    saved = _forced
    _forced = (
        gettext.NullTranslations()
        if code == "en"
        else gettext.translation(DOMAIN, LOCALE_DIR, languages=[code])
    )
    try:
        yield
    finally:
        _forced = saved


def _(message: str) -> str:
    """Translate a message in the locale's language.

    Args:
        message: The English message.

    Returns:
        Its translation, or the message itself.
    """
    if not message:
        return message
    if _forced is not None:
        return _forced.gettext(message)
    return gettext.dgettext(DOMAIN, message)


def N_(message: str) -> str:  # noqa: N802 (the gettext convention)
    """Mark a message for extraction, to be translated when shown.

    Args:
        message: The English message.

    Returns:
        The message unchanged.
    """
    return message


def ngettext(singular: str, plural: str, count: int = 2) -> str:
    """Mark a plural message of argparse or click for extraction.

    Args:
        singular: The singular form.
        plural: The plural form.
        count: Unused.

    Returns:
        The singular, unchanged.
    """
    del plural, count
    return singular


# The words argparse and click translate through gettext, with the exact
# English text of Python 3.13 and click 8.5. Never called for their value.
THIRD_PARTY: Final = (
    # argparse
    N_("usage: "),
    N_("%(heading)s:"),
    N_("positional arguments"),
    N_("options"),
    N_("show this help message and exit"),
    N_("%(prog)s: error: %(message)s\n"),
    N_("the following arguments are required: %s"),
    N_("invalid choice: %(value)r (choose from %(choices)s)"),
    N_("unrecognized arguments: %s"),
    N_("expected one argument"),
    N_("argument %(argument_name)s: %(message)s"),
    N_("invalid %(type)s value: %(value)r"),
    N_("ambiguous option: %(option)s could match %(matches)s"),
    # click
    N_("Usage:"),
    N_("Options"),
    N_("Commands"),
    N_("Show this message and exit."),
    N_("[OPTIONS]"),
    N_("COMMAND [ARGS]..."),
    N_("Error: {message}"),
    N_("Try '{command} {option}' for help."),
    N_("Missing argument"),
    N_("Missing option"),
    N_("Missing command."),
    N_("No such command {name!r}."),
    N_("No such option {name!r}."),
    N_("Invalid value for {param_hint}: {message}"),
    N_("Invalid value: {message}"),
    N_("Aborted!"),
    N_("default: {default}"),
    ngettext("{value!r} is not {choice}.", "{value!r} is not one of {choices}."),
    ngettext("Got unexpected extra argument ({args})", "Got unexpected extra arguments ({args})"),
    ngettext(
        "Option {name!r} requires an argument.", "Option {name!r} requires {nargs} arguments."
    ),
    ngettext("Did you mean {possibility}?", "(Did you mean one of: {possibilities}?)"),
)


# argparse ---------------------------------------------------------------------------


class HelpFormatter(argparse.HelpFormatter):
    """argparse help that wraps paragraphs but keeps the examples' layout."""

    def _fill_text(self, text: str, width: int, indent: str) -> str:
        if "\n" in text:
            return "".join(indent + line for line in text.splitlines(keepends=True))
        return super()._fill_text(text, width, indent)


def section_heading(text: str) -> str:
    """A section heading, with the colon the language wants (French: a space).

    Args:
        text: The translated heading.

    Returns:
        The heading and its colon.
    """
    return _("%(heading)s:") % {"heading": text}


def command_lines(command: str, width: int = 74) -> list[str]:
    """Split a long command line before its options, with shell continuations.

    Args:
        command: The command line.
        width: The longest line wanted.

    Returns:
        The lines; all but the last end with a backslash.
    """
    lines = [""]
    for part in re.split(r" (?=--)", command):
        if lines[-1] and len(lines[-1]) + len(part) + 3 > width:
            lines[-1] += " \\"
            lines.append("  " + part)
        else:
            lines[-1] = f"{lines[-1]} {part}" if lines[-1] else part
    return lines


def epilog(examples: Sequence[Example], footer: str = "") -> str:
    """The examples section of a parser's help, translated.

    Args:
        examples: The examples.
        footer: A translated line to add after them.

    Returns:
        The text, for a parser using :class:`HelpFormatter`.
    """
    lines = [section_heading(_("examples"))]
    for text, command in examples:
        lines += [f"  {_(text)}", *(f"    {line}" for line in command_lines(command))]
    if footer:
        lines += ["", footer]
    return "\n".join(lines)


def examples(parser: argparse.ArgumentParser, items: Sequence[Example]) -> None:
    """Give a parser its examples, shown after its options.

    Args:
        parser: A parser using :class:`HelpFormatter`.
        items: What it does and how, with real command lines.
    """
    parser.epilog = epilog(items)
    parser.examples = tuple(items)  # type: ignore[attr-defined]


def complete(action: argparse.Action, kind: str) -> argparse.Action:
    """Say how a shell completes an argument's value.

    Args:
        action: The argument.
        kind: ``file``, or a kind the program answers with ``__complete``.

    Returns:
        The argument.
    """
    action.complete = kind  # type: ignore[attr-defined]
    return action


# click ------------------------------------------------------------------------------


@contextlib.contextmanager
def _translated(command: click.Command, ctx: click.Context) -> Iterator[None]:
    """Show a command's help, its options' and its subcommands' translated."""
    params = command.get_params(ctx)
    objects: list[Any] = [command, *params]
    if isinstance(command, click.Group):
        objects += [command.get_command(ctx, name) for name in command.list_commands(ctx)]
    helps = [(o, o.help) for o in objects if getattr(o, "help", None)]
    usage = [(command, "options_metavar", command.options_metavar)]
    if isinstance(command, click.Group):
        usage.append((command, "subcommand_metavar", command.subcommand_metavar))
    metavars = [(p, p.metavar) for p in params if p.metavar]
    try:
        for target, text in helps:
            target.help = _(inspect.cleandoc(text))
        for param, metavar in metavars:
            param.metavar = _(metavar)
        for target, name, value in usage:
            setattr(target, name, value and _(value))
        yield
    finally:
        for target, text in helps:
            target.help = text
        for param, metavar in metavars:
            param.metavar = metavar
        for target, name, value in usage:
            setattr(target, name, value)


def _format_examples(examples: Sequence[Example], formatter: click.HelpFormatter) -> None:
    if not examples:
        return
    with formatter.section(_("Examples")):
        for text, command in examples:
            formatter.write_text(_(text))
            for line in command_lines(command):
                formatter.write(f"{'':>{formatter.current_indent + 2}}{line}\n")


class _Formatter(click.HelpFormatter):
    def write_heading(self, heading: str) -> None:
        self.write(f"{'':>{self.current_indent}}{section_heading(heading)}\n")


class _Context(click.Context):
    formatter_class = _Formatter


class LocalizedCommand(click.Command):
    """A click command with translated help and examples."""

    context_class = _Context

    def __init__(self, *args: Any, examples: Sequence[Example] = (), **kwargs: Any) -> None:
        """Create the command.

        Args:
            args: Passed to click.
            examples: What it does and how, with real command lines.
            kwargs: Passed to click.
        """
        super().__init__(*args, **kwargs)
        self.examples = tuple(examples)

    def format_help(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        """Write the help, translated."""
        with _translated(self, ctx):
            super().format_help(ctx, formatter)

    def format_epilog(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        """Write the examples."""
        _format_examples(self.examples, formatter)


class LocalizedGroup(AppGroup):
    """A command group (with the Flask app context) translated, with examples."""

    command_class = LocalizedCommand
    context_class = _Context

    def __init__(self, *args: Any, examples: Sequence[Example] = (), **kwargs: Any) -> None:
        """Create the group.

        Args:
            args: Passed to click.
            examples: What it does and how, with real command lines.
            kwargs: Passed to click.
        """
        super().__init__(*args, **kwargs)
        self.examples = tuple(examples)

    def format_help(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        """Write the help, translated."""
        with _translated(self, ctx):
            super().format_help(ctx, formatter)

    def format_epilog(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        """Write the examples."""
        _format_examples(self.examples, formatter)


LocalizedGroup.group_class = LocalizedGroup


class CompletedArgument(click.Argument):
    """A click argument whose values a shell asks the program for."""

    def __init__(self, *args: Any, complete: str = "", **kwargs: Any) -> None:
        """Create the argument.

        Args:
            args: Passed to click.
            complete: The kind the program answers with ``__complete``.
            kwargs: Passed to click.
        """
        super().__init__(*args, **kwargs)
        self.complete = complete
