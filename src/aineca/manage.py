# SPDX-License-Identifier: GPL-3.0-or-later
"""The ``aineca-manage`` command: database, audit chain and accounts.

It holds AINECA's own command groups only (``db``, ``audit``, ``user``), not
Flask's development commands. The packaged ``/usr/bin/aineca-manage`` runs it
as the ``aineca`` user.

``aineca-manage __complete users`` prints the user names, one per line, for
shell completion; it prints nothing when the database cannot be read.
"""

from __future__ import annotations

import sys
from collections.abc import Sequence

from flask import Flask
from flask.cli import ScriptInfo

from aineca import clitext
from aineca.cli import audit_cli, db_cli, user_cli
from aineca.clitext import N_, LocalizedGroup

PROG = "aineca-manage"

cli = LocalizedGroup(
    PROG,
    help=N_("Manage AINECA: database schema, audit chain and accounts."),
    examples=[
        (N_("After installing or upgrading the package:"), "aineca-manage db upgrade"),
        (N_("Create the first administrator:"), "aineca-manage user create max --role admin"),
        (N_("Show a command's options and examples:"), "aineca-manage user create --help"),
    ],
)
cli.add_command(db_cli)
cli.add_command(audit_cli)
cli.add_command(user_cli)


def _create_app() -> Flask:
    from aineca import create_app  # noqa: PLC0415

    return create_app()


def complete(kind: str) -> list[str]:
    """Values a shell offers for an argument.

    Args:
        kind: ``users``.

    Returns:
        The values, or nothing when they cannot be read.
    """
    if kind != "users":
        return []
    try:
        from sqlalchemy import select  # noqa: PLC0415

        from aineca import create_app  # noqa: PLC0415
        from aineca.db import get_session  # noqa: PLC0415
        from aineca.models.auth import User  # noqa: PLC0415

        app = create_app()
        with app.app_context():
            return list(get_session().scalars(select(User.username).order_by(User.username)))
    except Exception:  # noqa: BLE001 (completion must never fail loudly)
        return []


def main(argv: Sequence[str] | None = None) -> int:
    """Run ``aineca-manage``.

    Args:
        argv: Command-line arguments; defaults to ``sys.argv``.

    Returns:
        0 after completion; otherwise click exits with the command's status.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["__complete"]:
        sys.stdout.write(
            "".join(f"{value}\n" for value in complete(args[1:2][0] if args[1:] else ""))
        )
        return 0
    clitext.setup()
    info = ScriptInfo(create_app=_create_app, set_debug_flag=False, load_dotenv_defaults=False)
    # Click handles --help, errors and exit codes, then exits.
    return cli.main(args, prog_name=PROG, obj=info)
