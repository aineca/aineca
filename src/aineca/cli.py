# SPDX-License-Identifier: GPL-3.0-or-later
"""Command-line tools added to ``flask --app aineca``."""

from __future__ import annotations

import re
import sys

import click
from alembic import command
from alembic.config import Config
from flask import current_app
from flask.cli import AppGroup
from sqlalchemy import text

from aineca.db import get_engine, get_session
from aineca.paths import data_dir

db_cli = AppGroup("db", help="Database schema migrations (Alembic).")


def alembic_config() -> Config:
    """Build an Alembic configuration for the current application.

    Returns:
        The configuration, pointing at the packaged migrations and the
        application's database.
    """
    config = Config(stdout=sys.stdout)
    config.set_main_option("script_location", str(data_dir("migrations")))
    # ConfigParser interpolation: a literal % must be doubled.
    config.set_main_option("sqlalchemy.url", current_app.config["DATABASE_URL"].replace("%", "%%"))
    return config


@db_cli.command("upgrade")
@click.argument("revision", default="head")
def upgrade(revision: str) -> None:
    """Upgrade the database schema to REVISION (default: head)."""
    command.upgrade(alembic_config(), revision)


@db_cli.command("current")
def current() -> None:
    """Show the database's current schema revision."""
    command.current(alembic_config(), verbose=True)


SIGNER_ROLE = re.compile(r"[a-z_][a-z0-9_-]{0,62}")


@db_cli.command("grant-signer")
@click.argument("role")
def grant_signer(role: str) -> None:
    """Let the signer's database ROLE append to the audit chain.

    Run it as the owner of the tables (the web tier's role), once the role
    exists: sudo -u postgres createuser aineca-signer. The signer may read
    the chain, append entries and checkpoints, and move the chain's head;
    nothing else.
    """
    if not SIGNER_ROLE.fullmatch(role):
        raise click.BadParameter("a role name has lower-case letters, digits, - and _")
    engine = get_engine()
    quoted = engine.dialect.identifier_preparer.quote(role)
    statements = [
        f"GRANT USAGE ON SCHEMA public TO {quoted}",
        f"GRANT SELECT, INSERT ON audit_entries, audit_checkpoints TO {quoted}",
        f"GRANT SELECT, UPDATE ON audit_head TO {quoted}",
        f"GRANT USAGE ON SEQUENCE audit_checkpoints_id_seq TO {quoted}",
    ]
    with engine.begin() as connection:
        for statement in statements:
            connection.execute(text(statement))
    click.echo(f"{role} may now append to the audit chain")


audit_cli = AppGroup("audit", help="The audit chain: status, verification, checkpoints.")


@audit_cli.command("status")
def audit_status() -> None:
    """Show the number of entries and the latest checkpoint."""
    from aineca import audit  # noqa: PLC0415

    state = audit.status(get_session())
    click.echo(f"entries: {state.entries}")
    if state.last_checkpoint is None:
        click.echo("checkpoints: none")
    else:
        last = state.last_checkpoint
        click.echo(f"last checkpoint: entry {last.seq}, {last.time.isoformat()}")
    click.echo(f"entries not yet signed: {state.unsigned}")


@audit_cli.command("verify")
def audit_verify() -> None:
    """Recompute the chain and check every checkpoint; exit 1 on a problem."""
    from aineca import audit  # noqa: PLC0415

    report = audit.verify(get_session())
    click.echo(f"entries checked: {report.entries}, checkpoints checked: {report.checkpoints}")
    click.echo(f"signed up to entry: {report.signed_up_to}")
    for fingerprint in report.key_fingerprints:
        click.echo(f"audit key sha256: {fingerprint}")
    for problem in report.problems:
        click.echo(f"{problem.kind} {problem.seq}: {problem.message}", err=True)
    if not report.ok:
        sys.exit(1)
    click.echo("the audit chain verifies")


@audit_cli.command("checkpoint")
@click.option("--if-unsigned", is_flag=True, help="Only when entries are waiting (for a timer).")
def audit_checkpoint(*, if_unsigned: bool) -> None:
    """Ask the audit key's signer to sign a checkpoint."""
    from aineca import audit  # noqa: PLC0415
    from aineca.audit.checkpoint import (  # noqa: PLC0415
        CheckpointNotConfiguredError,
        request_checkpoint,
    )

    if if_unsigned and audit.status(get_session()).unsigned == 0:
        return
    try:
        job = request_checkpoint()
    except CheckpointNotConfiguredError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"checkpoint requested: job {job}")


user_cli = AppGroup("user", help="Accounts and roles, when no administrator can sign in.")


def _cli_actor() -> str:
    import getpass  # noqa: PLC0415

    return f"{getpass.getuser()} via aineca-manage"


def _setup_link(secret: str) -> str:
    base = current_app.config["PUBLIC_URL"].rstrip("/")
    return f"{base}/setup/{secret}" if base else f"/setup/{secret} (on AINECA's address)"


@user_cli.command("list")
def user_list() -> None:
    """List the accounts and their roles."""
    from sqlalchemy import select  # noqa: PLC0415

    from aineca.models.auth import User  # noqa: PLC0415

    for user in get_session().scalars(select(User).order_by(User.username)):
        state = "active" if user.active else "disabled"
        if user.setup_hash is not None:
            state += ", waiting for setup"
        roles = ",".join(sorted(user.role_names)) or "-"
        click.echo(f"{user.username}\t{roles}\t{state}")


@user_cli.command("create")
@click.argument("username")
@click.option("--role", "roles", multiple=True, help="admin, ca, ra or auditor; repeat for more.")
@click.option("--name", "display_name", default="", help="The name shown.")
@click.option("--email", default="", help="An e-mail address.")
def user_create(username: str, roles: tuple[str, ...], display_name: str, email: str) -> None:
    """Create an account and print its one-time setup link."""
    from aineca.auth import accounts  # noqa: PLC0415

    session = get_session()
    try:
        user, secret = accounts.create(
            session,
            actor=_cli_actor(),
            username=username,
            roles=roles,
            display_name=display_name,
            email=email,
        )
    except accounts.AccountError as exc:
        session.rollback()
        click.echo(f"refused: {exc}", err=True)
        sys.exit(1)
    session.commit()
    click.echo(f"account {user.username} created; setup link (works once, for 72 hours):")
    click.echo(_setup_link(secret))


@user_cli.command("reset")
@click.argument("username")
def user_reset(username: str) -> None:
    """Remove an account's password and factors and print a new setup link."""
    from aineca.auth import accounts  # noqa: PLC0415

    session = get_session()
    user = accounts.find(session, username)
    if user is None:
        click.echo(f"no account {username}", err=True)
        sys.exit(1)
    secret = accounts.reset(session, user, actor=_cli_actor())
    session.commit()
    click.echo(f"account {user.username} reset; setup link (works once, for 72 hours):")
    click.echo(_setup_link(secret))


@user_cli.command("update")
@click.argument("username")
@click.option("--role", "roles", multiple=True, help="The new roles; repeat for more.")
@click.option("--no-roles", is_flag=True, help="Remove every role.")
@click.option("--enable/--disable", "active", default=None, help="Allow or refuse sign-in.")
def user_update(
    username: str, roles: tuple[str, ...], *, no_roles: bool, active: bool | None
) -> None:
    """Change an account's roles or state."""
    from aineca.auth import accounts  # noqa: PLC0415

    session = get_session()
    user = accounts.find(session, username)
    if user is None:
        click.echo(f"no account {username}", err=True)
        sys.exit(1)
    try:
        changes = accounts.update(
            session,
            user,
            actor=_cli_actor(),
            acting_user=None,
            roles=[] if no_roles else (roles or None),
            active=active,
        )
    except accounts.AccountError as exc:
        session.rollback()
        click.echo(f"refused: {exc}", err=True)
        sys.exit(1)
    session.commit()
    click.echo(f"{user.username}: {changes or 'no change'}")
