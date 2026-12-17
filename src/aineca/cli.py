# SPDX-License-Identifier: GPL-3.0-or-later
"""The ``aineca-manage`` commands (also under ``flask --app aineca``).

Help texts are marked with ``N_`` and translated when shown (see
:mod:`aineca.clitext`); each command has real examples.
"""

from __future__ import annotations

import re
import sys

import click
from alembic import command
from alembic.config import Config
from flask import current_app
from sqlalchemy import Engine, text

from aineca.auth.roles import ROLES
from aineca.clitext import N_, CompletedArgument, LocalizedGroup
from aineca.config import signer_role
from aineca.db import get_engine, get_session
from aineca.inputs import visible
from aineca.paths import data_dir

db_cli = LocalizedGroup(
    "db",
    help=N_("Database schema migrations (Alembic)."),
    examples=[(N_("Bring the schema up to date after an upgrade:"), "aineca-manage db upgrade")],
)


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


@db_cli.command(
    "upgrade",
    help=N_("Upgrade the database schema to REVISION (default: head)."),
    examples=[
        (N_("Apply every migration:"), "aineca-manage db upgrade"),
        (N_("Go to a given revision:"), "aineca-manage db upgrade 0002"),
    ],
)
@click.argument("revision", default="head", metavar=N_("REVISION"))
def upgrade(revision: str) -> None:
    """Upgrade the database schema to REVISION (default: head)."""
    command.upgrade(alembic_config(), revision)
    role = signer_role(current_app.config)
    if revision != "head" or role is None:
        return
    engine = get_engine()
    with engine.connect() as connection:
        known = connection.execute(
            text("SELECT 1 FROM pg_roles WHERE rolname = :role"), {"role": role}
        ).scalar()
    if known:
        _grant_signer(engine, role)
    else:
        click.echo(
            f"the signer's database role {role} does not exist yet; create it with\n"
            f"  sudo -u postgres createuser {role}\n"
            f"  sudo aineca-manage db grant-signer {role}",
            err=True,
        )


@db_cli.command(
    "current",
    help=N_("Show the database's current schema revision."),
    examples=[(N_("Check which revision the database is at:"), "aineca-manage db current")],
)
def current() -> None:
    """Show the database's current schema revision."""
    command.current(alembic_config(), verbose=True)


ROLE_NAME = re.compile(r"[a-z_][a-z0-9_-]{0,62}")


def _grant_signer(engine: Engine, role: str) -> None:
    """Give the signer's role the rights it needs, and take any other away.

    It appends entries and checkpoints. It reads them because it recomputes
    the chain before signing it, and moves the head, which is what links an
    entry to the one before.

    To issue, it reads the request, its approvals, profile and CA, adds the
    certificate and says how the request ended. It also lists the keys it
    serves, and makes the CRLs and OCSP responses. It never reads the accounts.
    Tables that a pending migration will create are left for ``db upgrade``, which calls this again.

    Args:
        engine: The database, as the owner of the tables.
        role: The signer's role.
    """
    quoted = engine.dialect.identifier_preparer.quote(role)
    with engine.begin() as connection:
        for statement in (
            f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {quoted}",
            f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {quoted}",
            f"GRANT USAGE ON SCHEMA public TO {quoted}",
            f"GRANT SELECT, INSERT ON audit_entries, audit_checkpoints TO {quoted}",
            f"GRANT SELECT, UPDATE (seq, hash) ON audit_head TO {quoted}",
            f"GRANT USAGE ON SEQUENCE audit_checkpoints_id_seq TO {quoted}",
        ):
            connection.execute(text(statement))
        if connection.scalar(text("SELECT to_regclass('public.certificate_requests')")) is None:
            return
        for statement in (
            "GRANT SELECT ON certificate_authorities, profiles, profile_versions, "
            f"certificate_requests TO {quoted}",
            f"GRANT UPDATE (status, failure) ON certificate_requests TO {quoted}",
            f"GRANT SELECT, INSERT ON certificates TO {quoted}",
            f"GRANT USAGE ON SEQUENCE certificates_id_seq TO {quoted}",
            f"GRANT SELECT, INSERT, DELETE ON signer_keys TO {quoted}",
        ):
            connection.execute(text(statement))
        if connection.scalar(text("SELECT to_regclass('public.request_approvals')")) is not None:
            connection.execute(
                text(f"GRANT SELECT ON request_approvals, request_officers TO {quoted}")
            )
        if connection.scalar(text("SELECT to_regclass('public.crls')")) is not None:
            for statement in (
                f"GRANT SELECT, INSERT, DELETE ON crls TO {quoted}",
                f"GRANT SELECT, INSERT ON ocsp_responders TO {quoted}",
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON ocsp_responses TO {quoted}",
                f"GRANT USAGE ON SEQUENCE crls_id_seq, ocsp_responders_id_seq TO {quoted}",
            ):
                connection.execute(text(statement))
        # What its CRLs list of the CAs below.
        if connection.scalar(text("SELECT to_regclass('public.earlier_ca_certificates')")):
            connection.execute(text(f"GRANT SELECT ON earlier_ca_certificates TO {quoted}"))


@db_cli.command(
    "grant-signer",
    help=N_(
        "Give the signer's database ROLE the rights it needs: append to the audit chain, "
        "read approved requests with their profile and CA, and add certificates. The "
        "package and 'db upgrade' do it for a local PostgreSQL; otherwise, run it once "
        "the role exists."
    ),
    examples=[
        (N_("Allow the aineca-signer role:"), "aineca-manage db grant-signer aineca-signer"),
    ],
)
@click.argument("role", metavar=N_("ROLE"))
def grant_signer(role: str) -> None:
    """Let the signer's database ROLE append to the audit chain.

    Run it as the owner of the tables (the web tier's role), once the role
    exists. Any other right the role had on AINECA's tables is taken away.
    """
    if not ROLE_NAME.fullmatch(role):
        raise click.BadParameter("a role name has lower-case letters, digits, - and _")
    _grant_signer(get_engine(), role)
    click.echo(f"{role} may now append to the audit chain")


audit_cli = LocalizedGroup(
    "audit",
    help=N_("The audit chain: status, verification, checkpoints."),
    examples=[(N_("Check the whole chain:"), "aineca-manage audit verify")],
)


@audit_cli.command(
    "status",
    help=N_("Show the number of entries and the latest checkpoint."),
    examples=[(N_("See how many entries wait for a checkpoint:"), "aineca-manage audit status")],
)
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


@audit_cli.command(
    "verify",
    help=N_("Recompute the chain and check every checkpoint; exit 1 on a problem."),
    examples=[(N_("Verify the chain, for a monitoring check:"), "aineca-manage audit verify")],
)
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


@audit_cli.command(
    "checkpoint",
    help=N_("Ask the audit key's signer to sign a checkpoint."),
    examples=[
        (N_("Sign a checkpoint now:"), "aineca-manage audit checkpoint"),
        (
            N_("Only if entries are waiting, as the timer does:"),
            "aineca-manage audit checkpoint --if-unsigned",
        ),
    ],
)
@click.option(
    "--if-unsigned", is_flag=True, help=N_("Only when entries are waiting (for a timer).")
)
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


user_cli = LocalizedGroup(
    "user",
    help=N_("Accounts and roles, when no administrator can sign in."),
    examples=[
        (N_("Create the first administrator:"), "aineca-manage user create max --role admin"),
    ],
)


def _cli_actor() -> str:
    import getpass  # noqa: PLC0415

    return f"{getpass.getuser()} via aineca-manage"


def _setup_link(secret: str) -> str:
    base = current_app.config["PUBLIC_URL"].rstrip("/")
    return f"{base}/setup/{secret}" if base else f"/setup/{secret} (on AINECA's address)"


@user_cli.command(
    "list",
    help=N_("List the accounts, their roles and their state."),
    examples=[(N_("List every account:"), "aineca-manage user list")],
)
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


@user_cli.command(
    "create",
    help=N_("Create an account and print its one-time setup link."),
    examples=[
        (N_("Create the first administrator:"), "aineca-manage user create max --role admin"),
        (
            N_("An RA officer who is also an auditor, with a name:"),
            'aineca-manage user create alice --role ra --role auditor --name "Alice Martin"',
        ),
    ],
)
@click.argument("username", metavar=N_("USERNAME"))
@click.option(
    "--role",
    "roles",
    multiple=True,
    type=click.Choice(ROLES),
    help=N_("A role: admin, ca, ra, auditor or subscriber; repeat for more."),
)
@click.option("--name", "display_name", default="", help=N_("The name shown."))
@click.option("--email", default="", help=N_("An e-mail address."))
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
        click.echo(f"refused: {visible(str(exc))}", err=True)
        sys.exit(1)
    session.commit()
    click.echo(f"account {user.username} created; setup link (works once, for 72 hours):")
    click.echo(_setup_link(secret))


@user_cli.command(
    "reset",
    help=N_(
        "Remove an account's password, factors, tokens and certificates, end its "
        "sessions, and print a new setup link."
    ),
    examples=[(N_("Max lost their security key:"), "aineca-manage user reset max")],
)
@click.argument("username", cls=CompletedArgument, complete="users", metavar=N_("USERNAME"))
def user_reset(username: str) -> None:
    """Remove an account's password and factors and print a new setup link."""
    from aineca.auth import accounts  # noqa: PLC0415

    session = get_session()
    user = accounts.find(session, username)
    if user is None:
        click.echo(f"no account {visible(username)}", err=True)
        sys.exit(1)
    secret = accounts.reset(session, user, actor=_cli_actor())
    session.commit()
    click.echo(f"account {user.username} reset; setup link (works once, for 72 hours):")
    click.echo(_setup_link(secret))


@user_cli.command(
    "update",
    help=N_("Change an account's roles or state."),
    examples=[
        (N_("Make alice a CA administrator only:"), "aineca-manage user update alice --role ca"),
        (N_("Refuse sign-in to bob:"), "aineca-manage user update bob --disable"),
    ],
)
@click.argument("username", cls=CompletedArgument, complete="users", metavar=N_("USERNAME"))
@click.option(
    "--role",
    "roles",
    multiple=True,
    type=click.Choice(ROLES),
    help=N_("The new roles; repeat for more."),
)
@click.option("--no-roles", is_flag=True, help=N_("Remove every role."))
@click.option("--enable/--disable", "active", default=None, help=N_("Allow or refuse sign-in."))
def user_update(
    username: str, roles: tuple[str, ...], *, no_roles: bool, active: bool | None
) -> None:
    """Change an account's roles or state."""
    from aineca.auth import accounts  # noqa: PLC0415

    session = get_session()
    user = accounts.find(session, username)
    if user is None:
        click.echo(f"no account {visible(username)}", err=True)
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
        click.echo(f"refused: {visible(str(exc))}", err=True)
        sys.exit(1)
    session.commit()
    click.echo(f"{user.username}: {changes or 'no change'}")
