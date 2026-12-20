# SPDX-License-Identifier: GPL-3.0-or-later
"""The ``aineca-manage`` commands (also under ``flask --app aineca``).

Help texts are marked with ``N_`` and translated when shown (see
:mod:`aineca.clitext`); each command has real examples.
"""

from __future__ import annotations

import contextlib
import re
import sys
from collections.abc import Callable
from typing import Final

import click
from alembic import command
from alembic.config import Config
from flask import current_app
from sqlalchemy import Connection, Engine, create_engine, text
from sqlalchemy.exc import SQLAlchemyError

from aineca import schema
from aineca.auth.roles import ROLES
from aineca.clitext import N_, CompletedArgument, LocalizedGroup, _
from aineca.config import (
    ConfigError,
    owner_database_url,
    owner_role,
    shared_roles,
    signer_role,
    web_role,
)
from aineca.db import get_session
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
    url = owner_database_url(current_app.config)
    config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return config


def owner_engine() -> Engine:
    """Connect as the tables' owner, who alone gives rights on them.

    Returns:
        A new engine; the caller disposes of it.
    """
    return create_engine(owner_database_url(current_app.config), pool_pre_ping=True)


def _role_exists(engine: Engine, role: str) -> bool:
    with engine.connect() as connection:
        found = connection.execute(
            text("SELECT 1 FROM pg_roles WHERE rolname = :role"), {"role": role}
        ).scalar()
    return bool(found)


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
    engine = owner_engine()
    try:
        _check_owner(engine)
        command.upgrade(alembic_config(), revision)
        if revision == "head":
            _renew_rights(engine)
        click.echo(schema.read(engine).describe())
    finally:
        engine.dispose()


def _check_owner(engine: Engine) -> None:
    """Refuse to work on tables the web tier could still change at will.

    The role that runs the migrations must own the tables. The web tier's role
    must own neither the tables, nor the database, nor the schema, and may not
    create in it: any of these would let it drop or replace what keeps the
    audit chain append-only (ADR 0042).

    Args:
        engine: The database, as the role that runs the migrations.

    Raises:
        click.ClickException: If any of this does not hold.
    """
    web = web_role(current_app.config)
    with engine.connect() as connection:
        me, superuser, database, db_owner, schema_owner = connection.execute(
            text(
                "SELECT current_user, r.rolsuper, current_database(), "
                "pg_get_userbyid(d.datdba), pg_get_userbyid(n.nspowner) "
                "FROM pg_roles r, pg_database d, pg_namespace n "
                "WHERE r.rolname = current_user AND d.datname = current_database() "
                "AND n.nspname = 'public'"
            )
        ).one()
        # From the catalogue: a role that may not use the schema still reads it.
        holder = connection.scalar(
            text(
                "SELECT pg_get_userbyid(relowner) FROM pg_class "
                "WHERE relnamespace = 'public'::regnamespace AND relname = 'alembic_version'"
            )
        )
        may_create = connection.scalar(
            text(
                "SELECT has_schema_privilege(:web, 'public', 'CREATE') "
                "FROM pg_roles WHERE rolname = :web"
            ),
            {"web": web},
        )
    if schema_owner == "pg_database_owner":
        schema_owner = db_owner
    owned = [
        what
        for what, owner in (
            ("the tables", holder),
            ("the database", db_owner),
            ("the schema public", schema_owner),
        )
        if web and web != me and owner == web
    ]
    if owned or (web != me and may_create):
        found = ", ".join(owned) or _("the right to create in the schema public")
        raise click.ClickException(
            _(
                "the web tier's role {role} holds {found}, so it could undo what guards "
                "the audit chain. Hand them over first, as root:\n"
                "  aineca-manage db handover | sudo -u postgres psql -X -d {database}\n"
                "(see 'Database roles' in the administration help)"
            ).format(role=web, found=found, database=database)
        )
    if holder not in (None, me) and not superuser:
        raise click.ClickException(
            _(
                "the tables belong to the role {holder}, not to {me}, which runs the "
                "migrations: set owner_database_url to the role that owns them"
            ).format(holder=holder, me=me)
        )


# What a part that shares the web tier's database role must change, by part.
_SHARED_ROLE: Final = {
    "owner": N_(
        "the owner uses the web tier's database role, which ADR 0042 forbids: set "
        "owner_database_url (see 'Database roles' in the administration help)"
    ),
    "signer": N_(
        "the signer uses the web tier's database role, which ADR 0042 forbids: set "
        "signer_database_url (see 'Database roles' in the administration help)"
    ),
}


def _renew_rights(engine: Engine) -> None:
    """Give the web tier and the signer their rights again, and say what is wrong.

    Args:
        engine: The database, as the tables' owner.
    """
    config = current_app.config
    try:
        signer = signer_role(config)
    except ConfigError:
        signer = None  # its login is the signer's alone: grant-signer gives its rights
    for role, grant, command_name in (
        (owner_role(config) and web_role(config), _grant_web, "grant-web"),
        (signer, _grant_signer, "grant-signer"),
    ):
        if not role:
            continue
        if _role_exists(engine, role):
            grant(engine, role)
        else:
            click.echo(
                _(
                    "the database role {role} does not exist yet; create it with\n"
                    "  sudo -u postgres createuser {role}\n"
                    "  sudo aineca-manage db {command} {role}"
                ).format(role=role, command=command_name),
                err=True,
            )
    for what in shared_roles(config):
        click.echo(
            _(_SHARED_ROLE[what]),
            err=True,
        )


@db_cli.command(
    "status",
    help=N_(
        "Say whether the database's schema is the one this version needs. Exits with 0 when it "
        "is, 3 when migrations wait for 'aineca-manage db upgrade', 4 when the database comes "
        "from a later version, and 1 when it cannot be read."
    ),
    examples=[(N_("Check before starting the services:"), "aineca-manage db status")],
)
def status() -> None:
    """Say whether the schema is the one this version needs; exit 3 or 4 if not."""
    engine = schema.connect(owner_database_url(current_app.config))
    try:
        found = schema.read(engine)
    except SQLAlchemyError as exc:
        raise click.ClickException(
            _("the database's schema could not be read: {error}").format(
                error=schema.first_line(exc)
            )
        ) from None
    finally:
        engine.dispose()
    click.echo(found.describe())
    if found.status:
        sys.exit(found.status)


@db_cli.command(
    "current",
    help=N_("Show the database's current schema revision."),
    examples=[(N_("Check which revision the database is at:"), "aineca-manage db current")],
)
def current() -> None:
    """Show the database's current schema revision."""
    command.current(alembic_config(), verbose=True)


ROLE_NAME = re.compile(r"[a-z_][a-z0-9_-]{0,62}")


LOCK_FUNCTION = "aineca_audit_lock_head()"


def _run_grants(connection: Connection, statements: list[str]) -> None:
    """Run statements on rights, which take no bound parameters.

    Args:
        connection: The database, as the owner of the tables.
        statements: The statements, made of fixed text and a quoted role.
    """
    for statement in statements:
        # GRANT and REVOKE take no bound parameters: the role is quoted as an
        # identifier by the dialect (and checked against ROLE_NAME when given on
        # the command line); the rest is fixed text.
        connection.execute(text(statement))  # nosemgrep: avoid-sqlalchemy-text


def _grant_lock(connection: Connection, quoted: str, before: str) -> None:
    """Let a role lock the head of the audit chain, once the function exists.

    Until "db upgrade" creates it, the code still running moves the head
    itself: the role keeps that right, or every audited action would fail.

    Args:
        connection: The database, as the owner of the tables.
        quoted: The role, quoted.
        before: The right on the head that the code before ADR 0042 needs.
    """
    if connection.scalar(text("SELECT to_regprocedure(:name)"), {"name": LOCK_FUNCTION}) is None:
        _run_grants(connection, [f"GRANT {before} ON audit_head TO {quoted}"])
        return
    _run_grants(
        connection,
        [
            f"REVOKE ALL ON FUNCTION {LOCK_FUNCTION} FROM {quoted}",
            f"GRANT EXECUTE ON FUNCTION {LOCK_FUNCTION} TO {quoted}",
        ],
    )


def _grant_web(engine: Engine, role: str) -> None:
    """Give the web tier's role its rights, now that it no longer owns the tables.

    It reads and writes AINECA's tables, but only appends to the audit chain
    and to the records of who opened an account and of the keys reported as
    compromised: it cannot change or delete an
    entry, write a checkpoint or move the head itself (ADR 0042). It only adds
    the personal values the chain refers to (ADR 0019), and the digests of
    the names tokens were given (ADR 0043). What the signers sign is theirs
    to add: it adds only the CRLs of a ceremony, and changes no CRL and no
    OCSP response, but when one is due again. It never truncates a
    table, nor touches the schema.

    Args:
        engine: The database, as the owner of the tables.
        role: The web tier's role.
    """
    quoted = engine.dialect.identifier_preparer.quote(role)
    with engine.begin() as connection:
        statements = [
            f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {quoted}",
            f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {quoted}",
            # Clusters older than PostgreSQL 15 let everyone create in public.
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
            f"GRANT USAGE ON SCHEMA public TO {quoted}",
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {quoted}",
            f"REVOKE INSERT, UPDATE, DELETE ON audit_head, audit_checkpoints FROM {quoted}",
            f"REVOKE UPDATE, DELETE ON audit_entries FROM {quoted}",
            f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {quoted}",
        ]
        if connection.scalar(text("SELECT to_regclass('public.alembic_version')")):
            statements.append(f"REVOKE INSERT, UPDATE, DELETE ON alembic_version FROM {quoted}")
        # Who opened an account, and the keys reported as compromised: kept as
        # written, the signer reads them too.
        if connection.scalar(text("SELECT to_regclass('public.account_openings')")):
            statements.append(f"REVOKE UPDATE, DELETE ON account_openings FROM {quoted}")
        if connection.scalar(text("SELECT to_regclass('public.compromised_keys')")):
            statements.append(f"REVOKE UPDATE, DELETE ON compromised_keys FROM {quoted}")
        # Personal values the audit chain refers to: the web tier adds them,
        # never changes them, and erasing is not its own to do (ADR 0019).
        if connection.scalar(text("SELECT to_regclass('public.audit_personal_values')")):
            statements.append(f"REVOKE UPDATE, DELETE ON audit_personal_values FROM {quoted}")
        # What tokens were named (digests): added, never changed; erased with
        # the account's data, not by the web tier (ADR 0019).
        if connection.scalar(text("SELECT to_regclass('public.api_token_names')")):
            statements.append(f"REVOKE UPDATE, DELETE ON api_token_names FROM {quoted}")
        # What the signers sign: the certificates, the OCSP key's certificates
        # and the OCSP responses are theirs to add; the web tier adds only the
        # CRLs of a ceremony, and only marks a response due again.
        if connection.scalar(text("SELECT to_regclass('public.certificates')")):
            statements.append(f"REVOKE INSERT, DELETE ON certificates FROM {quoted}")
        if connection.scalar(text("SELECT to_regclass('public.crls')")):
            statements += [
                f"REVOKE UPDATE, DELETE ON crls FROM {quoted}",
                f"REVOKE INSERT, UPDATE, DELETE ON ocsp_responders, ocsp_responses FROM {quoted}",
                f"GRANT UPDATE (next_update) ON ocsp_responses TO {quoted}",
            ]
        _run_grants(connection, statements)
        _grant_lock(connection, quoted, "UPDATE")


def _grant_signer(engine: Engine, role: str) -> None:
    """Give the signer's role the rights it needs, and take any other away.

    It appends entries and checkpoints. It reads them because it recomputes
    the chain before signing it. It locks the head through a function of the
    owner's; a trigger of the owner's moves it.

    To issue, it reads the request, its approvals, profile and CA, adds the
    certificate and says how the request ended. It also lists the keys it
    serves, and makes the CRLs and OCSP responses. Of the accounts, it reads
    only whether they are active, their roles and who opened them. It reads
    the settings for the administrators' switch over self-approval; none of
    them is a secret.
    Tables that a pending migration will create are left for ``db upgrade``, which calls this again.

    Args:
        engine: The database, as the owner of the tables.
        role: The signer's role.
    """
    quoted = engine.dialect.identifier_preparer.quote(role)
    with engine.begin() as connection:
        _run_grants(
            connection,
            [
                f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {quoted}",
                f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {quoted}",
                f"GRANT USAGE ON SCHEMA public TO {quoted}",
                f"GRANT SELECT, INSERT ON audit_entries, audit_checkpoints TO {quoted}",
                f"GRANT SELECT ON audit_head TO {quoted}",
                f"GRANT USAGE ON SEQUENCE audit_checkpoints_id_seq TO {quoted}",
            ],
        )
        if connection.scalar(text("SELECT to_regclass('public.alembic_version')")):
            # The schema's version: it refuses to start on another one.
            _run_grants(connection, [f"GRANT SELECT ON alembic_version TO {quoted}"])
        _grant_lock(connection, quoted, "UPDATE (seq, hash)")
        if connection.scalar(text("SELECT to_regclass('public.certificate_requests')")) is None:
            return
        statements = [
            "GRANT SELECT ON certificate_authorities, profiles, profile_versions, "
            f"certificate_requests TO {quoted}",
            f"GRANT UPDATE (status, failure) ON certificate_requests TO {quoted}",
            f"GRANT SELECT, INSERT ON certificates TO {quoted}",
            f"GRANT USAGE ON SEQUENCE certificates_id_seq TO {quoted}",
            f"GRANT SELECT, INSERT, DELETE ON signer_keys TO {quoted}",
        ]
        if connection.scalar(text("SELECT to_regclass('public.settings')")):
            # The administrators' switch over self-approval, checked again.
            statements.append(f"GRANT SELECT ON settings TO {quoted}")
        if connection.scalar(text("SELECT to_regclass('public.request_approvals')")):
            statements.append(f"GRANT SELECT ON request_approvals, request_officers TO {quoted}")
        if connection.scalar(text("SELECT to_regclass('public.crls')")):
            statements += [
                f"GRANT SELECT, INSERT, DELETE ON crls TO {quoted}",
                f"GRANT SELECT, INSERT ON ocsp_responders TO {quoted}",
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON ocsp_responses TO {quoted}",
                f"GRANT USAGE ON SEQUENCE crls_id_seq, ocsp_responders_id_seq TO {quoted}",
            ]
        # What its CRLs list of the CAs below.
        if connection.scalar(text("SELECT to_regclass('public.earlier_ca_certificates')")):
            statements.append(f"GRANT SELECT ON earlier_ca_certificates TO {quoted}")
        # Whether the requester and the officers still stand for a request,
        # and nothing else of their accounts.
        statements += [
            f"GRANT SELECT (id, active) ON users TO {quoted}",
            f"GRANT SELECT ON user_roles TO {quoted}",
        ]
        if connection.scalar(text("SELECT to_regclass('public.account_openings')")):
            statements.append(f"GRANT SELECT ON account_openings TO {quoted}")
        if connection.scalar(text("SELECT to_regclass('public.compromised_keys')")):
            statements.append(f"GRANT SELECT ON compromised_keys TO {quoted}")
        _run_grants(connection, statements)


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

    It connects as the owner of the tables, once the role exists. Any other
    right the role had on AINECA's tables is taken away.
    """
    _grant_as_owner(_grant_signer, role)
    click.echo(_("{role} may now append to the audit chain").format(role=role))


@db_cli.command(
    "grant-web",
    help=N_(
        "Give the web tier's database ROLE its rights: read and write AINECA's tables, "
        "but only append to the audit chain. The package and 'db upgrade' do it for a "
        "local PostgreSQL; otherwise, run it once the role exists."
    ),
    examples=[(N_("Allow the aineca role:"), "aineca-manage db grant-web aineca")],
)
@click.argument("role", metavar=N_("ROLE"))
def grant_web(role: str) -> None:
    """Give the web tier's database ROLE its rights, as the owner of the tables."""
    _grant_as_owner(_grant_web, role)
    click.echo(
        _("{role} may now use AINECA's tables and append to the audit chain").format(role=role)
    )


def _grant_as_owner(grant: Callable[[Engine, str], None], role: str) -> None:
    if not ROLE_NAME.fullmatch(role):
        raise click.BadParameter("a role name has lower-case letters, digits, - and _")
    config = current_app.config
    others: dict[str, str] = {}
    if grant is _grant_web:
        with contextlib.suppress(ConfigError):  # its login may be unreadable here
            others["signer"] = signer_role(config) or ""
    else:
        others["web tier"] = web_role(config) or ""
    engine = owner_engine()
    try:
        with engine.connect() as connection:
            others["owner"] = str(connection.scalar(text("SELECT current_user")))
        for what, other in others.items():
            if role == other:
                # Its own rights would go, and every audited action fail with them.
                raise click.BadParameter(f"{role} is the {what}'s role")
        _check_owner(engine)
        grant(engine, role)
    finally:
        engine.dispose()


HANDOVER = """\
-- Hands AINECA's tables from {web} to {owner} (ADR 0042). Run it once, as a
-- PostgreSQL superuser, in AINECA's database; then: aineca-manage db upgrade
BEGIN;
-- Rather fail than wait behind a session that holds a table.
SET LOCAL lock_timeout = '10s';
SELECT set_config('aineca.web', {web_literal}, true),
       set_config('aineca.owner', {owner_literal}, true);
DO $$
DECLARE
    web text := current_setting('aineca.web');
    owner text := current_setting('aineca.owner');
    item record;
BEGIN
    IF (SELECT pg_get_userbyid(datdba) FROM pg_database
        WHERE datname = current_database()) = web THEN
        EXECUTE format('ALTER DATABASE %I OWNER TO %I', current_database(), owner);
    END IF;
    IF (SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'public') = web THEN
        EXECUTE format('ALTER SCHEMA public OWNER TO %I', owner);
    END IF;
    -- Tables first: their indexes and their own sequences follow them.
    FOR item IN SELECT c.oid::regclass AS name FROM pg_class c
            WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm')
            AND pg_get_userbyid(c.relowner) = web LOOP
        EXECUTE format('ALTER TABLE %s OWNER TO %I', item.name, owner);
    END LOOP;
    FOR item IN SELECT c.oid::regclass AS name FROM pg_class c
            WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'S'
            AND pg_get_userbyid(c.relowner) = web LOOP
        EXECUTE format('ALTER SEQUENCE %s OWNER TO %I', item.name, owner);
    END LOOP;
    FOR item IN SELECT p.oid::regprocedure AS name FROM pg_proc p
            WHERE p.pronamespace = 'public'::regnamespace
            AND pg_get_userbyid(p.proowner) = web LOOP
        EXECUTE format('ALTER ROUTINE %s OWNER TO %I', item.name, owner);
    END LOOP;
    FOR item IN SELECT t.oid::regtype AS name FROM pg_type t
            WHERE t.typnamespace = 'public'::regnamespace AND t.typtype IN ('e', 'd')
            AND pg_get_userbyid(t.typowner) = web LOOP
        EXECUTE format('ALTER TYPE %s OWNER TO %I', item.name, owner);
    END LOOP;
    REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    EXECUTE format('REVOKE CREATE ON SCHEMA public FROM %I', web);
END
$$;
COMMIT;
"""


@db_cli.command(
    "handover",
    help=N_(
        "Print the SQL that hands AINECA's tables from the web tier's role to the owner's "
        "role, for an installation made when the web tier owned them. Give it to psql as a "
        "PostgreSQL superuser, in AINECA's database (aineca-manage db handover | sudo -u "
        "postgres psql -X -d aineca), then run 'aineca-manage db upgrade'. The package does "
        "it for a local PostgreSQL."
    ),
    examples=[(N_("Print the SQL for this installation:"), "aineca-manage db handover")],
)
def handover() -> None:
    """Print the SQL that hands the tables over to their owner (ADR 0042)."""
    config = current_app.config
    web, owner = web_role(config), owner_role(config)
    if not web or not owner:
        raise click.ClickException(
            _(
                "the web tier and the owner use the same database role: set owner_database_url "
                "(see 'Database roles' in the administration help)"
            )
        )
    for role in (web, owner):
        if not ROLE_NAME.fullmatch(role):
            raise click.ClickException(
                _("{role} is not a role name AINECA uses").format(role=visible(role))
            )
    click.echo(
        HANDOVER.format(web=web, owner=owner, web_literal=f"'{web}'", owner_literal=f"'{owner}'"),
        nl=False,
    )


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
    click.echo(_("entries: {count}").format(count=state.entries))
    if state.last_checkpoint is None:
        click.echo(_("checkpoints: none"))
    else:
        last = state.last_checkpoint
        click.echo(
            _("last checkpoint: entry {seq}, {time}").format(
                seq=last.seq, time=last.time.isoformat()
            )
        )
    click.echo(_("entries not yet signed: {count}").format(count=state.unsigned))


@audit_cli.command(
    "verify",
    help=N_("Recompute the chain and check every checkpoint; exit 1 on a problem."),
    examples=[(N_("Verify the chain, for a monitoring check:"), "aineca-manage audit verify")],
)
def audit_verify() -> None:
    """Recompute the chain and check every checkpoint; exit 1 on a problem."""
    from aineca import audit  # noqa: PLC0415

    report = audit.verify(get_session())
    click.echo(
        _("entries checked: {entries}, checkpoints checked: {checkpoints}").format(
            entries=report.entries, checkpoints=report.checkpoints
        )
    )
    click.echo(_("signed up to entry: {seq}").format(seq=report.signed_up_to))
    for fingerprint in report.key_fingerprints:
        click.echo(f"audit key sha256: {fingerprint}")
    for problem in report.problems:
        click.echo(f"{problem.kind} {problem.seq}: {problem.message}", err=True)
    if not report.ok:
        sys.exit(1)
    click.echo(_("the audit chain verifies"))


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

    # The timer starts at boot, even while migrations wait.
    schema.refuse_another_schema(
        "aineca-manage audit checkpoint", current_app.config["DATABASE_URL"]
    )
    if if_unsigned and audit.status(get_session()).unsigned == 0:
        return
    try:
        job = request_checkpoint(get_session(), actor=_cli_actor(), timer=if_unsigned)
    except CheckpointNotConfiguredError as exc:
        raise click.ClickException(str(exc)) from exc
    if job is None:
        click.echo(_("the checkpoint asked for before still waits for the signer"))
        return
    click.echo(_("checkpoint requested: job {job}").format(job=job))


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
            N_("A registration officer who is also an auditor, with a name:"),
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
        click.echo(_("refused: {reason}").format(reason=visible(str(exc))), err=True)
        sys.exit(1)
    session.commit()
    click.echo(
        _("account {user} created; setup link (works once, for 72 hours):").format(
            user=user.username
        )
    )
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
    from aineca import signup  # noqa: PLC0415
    from aineca.auth import accounts  # noqa: PLC0415

    session = get_session()
    user = accounts.find(session, username)
    if user is None:
        click.echo(_("no account {user}").format(user=visible(username)), err=True)
        sys.exit(1)
    secret = accounts.reset(session, user, actor=_cli_actor())
    session.commit()
    signup.tell_reset(session, user, language="en")
    click.echo(
        _("account {user} reset; setup link (works once, for 72 hours):").format(user=user.username)
    )
    click.echo(_setup_link(secret))
    if not user.active:
        click.echo(_("the account is disabled: the link opens once it is enabled"), err=True)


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
        click.echo(_("no account {user}").format(user=visible(username)), err=True)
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
        click.echo(_("refused: {reason}").format(reason=visible(str(exc))), err=True)
        sys.exit(1)
    session.commit()
    click.echo(f"{user.username}: {changes or _('no change')}")
