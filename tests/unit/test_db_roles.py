# SPDX-License-Identifier: GPL-3.0-or-later
"""Three database roles: the tables' owner, the web tier and the signer (ADR 0042)."""

from __future__ import annotations

from collections.abc import Callable, Iterator

import psycopg
import pytest
from flask import Flask
from sqlalchemy import create_engine, make_url, text
from sqlalchemy.exc import DBAPIError, IntegrityError, ProgrammingError
from sqlalchemy.orm import Session

from aineca import audit
from aineca.auth import accounts, tokens
from aineca.db import get_engine, get_session
from tests.conftest import make_app, role_for

WEB = "aineca-web-test"
OWNER = "aineca-owner-test"
# Test roles only, dropped after each test.
PASSWORD = "test-only-role-password"

pytestmark = pytest.mark.services


def _drop(engine_url: str, role: str) -> None:
    engine = create_engine(engine_url)
    with engine.begin() as connection:
        found = text("SELECT 1 FROM pg_roles WHERE rolname = :role")
        if connection.execute(found, {"role": role}).scalar():
            # Back to the test login first: the role may own the schema itself.
            connection.execute(text(f'REASSIGN OWNED BY "{role}" TO CURRENT_USER'))
            connection.execute(text(f'DROP OWNED BY "{role}"'))
            connection.execute(text(f'DROP ROLE "{role}"'))
    engine.dispose()


@pytest.fixture
def roles(database_url: str) -> Iterator[Callable[[str], str]]:
    """Make login roles without any attribute, dropped afterwards."""
    made: list[str] = []

    def make(name: str) -> str:
        role = role_for(database_url, name)
        _drop(database_url, role)
        engine = create_engine(database_url)
        with engine.begin() as connection:
            connection.execute(text(f"CREATE ROLE \"{role}\" LOGIN PASSWORD '{PASSWORD}'"))
        engine.dispose()
        made.append(role)
        return role

    yield make
    for role in reversed(made):
        _drop(database_url, role)


def _as(database_url: str, role: str) -> str:
    """The test database, signing in as ROLE."""
    url = make_url(database_url).set(username=role, password=PASSWORD)
    return url.render_as_string(hide_password=False)


def _denied(app: Flask, *statements: str) -> None:
    with app.app_context():
        for statement in statements:
            with (
                pytest.raises(
                    (ProgrammingError, DBAPIError), match=r"permission denied|must be owner"
                ),
                get_engine().begin() as connection,
            ):
                connection.execute(text(statement))


def test_the_web_tier_only_appends_to_the_audit_chain(
    audit_app: Flask, database_url: str, redis_url: str, roles: Callable[[str], str]
) -> None:
    """The web tier owns nothing, so it cannot turn the chain's guards off."""
    web = roles(WEB)
    result = audit_app.test_cli_runner().invoke(args=["db", "grant-web", web])
    assert result.exit_code == 0, result.output
    as_web = make_app(DATABASE_URL=_as(database_url, web), REDIS_URL=redis_url)
    with as_web.app_context():
        session = get_session()
        audit.record(session, actor="max", action="user.create", target="user:a")
        audit.record(session, actor="max", action="user.create", target="user:b")
        session.commit()
        assert audit.status(session).entries == 2
        session.execute(text("SELECT count(*) FROM users")).scalar_one()
        session.execute(text("DELETE FROM users WHERE false"))
        session.rollback()
        # It adds the personal values the chain refers to, and token names.
        sam, _secret = accounts.create(
            session, actor="max", username="sam", roles=["subscriber"], email="sam@example.org"
        )
        tokens.create(session, sam, "script", 1, ["subscriber"])
        session.commit()
    _denied(
        as_web,
        "ALTER TABLE audit_entries DISABLE TRIGGER USER",
        "ALTER TABLE audit_checkpoints DISABLE TRIGGER USER",
        "DROP TRIGGER audit_entries_no_change ON audit_entries",
        "UPDATE audit_entries SET actor = 'forger'",
        "DELETE FROM audit_entries",
        "DELETE FROM audit_checkpoints",
        "UPDATE audit_head SET seq = 0",
        "TRUNCATE users",
        "DROP TABLE users",
        "UPDATE alembic_version SET version_num = '0001'",
        "CREATE TABLE intruder (id int)",
        "UPDATE account_openings SET at = now() - interval '1 year'",
        "DELETE FROM account_openings",
        "DELETE FROM compromised_keys",
        "UPDATE compromised_keys SET reported_by = 'x'",
        "UPDATE audit_personal_values SET value = 'x'",
        # Erasing goes with a record of it, the retention job's, not the web tier's.
        "DELETE FROM audit_personal_values",
        "UPDATE api_token_names SET digest = digest",
        "DELETE FROM api_token_names",
    )


def test_the_head_moves_only_with_its_entries(audit_app: Flask) -> None:
    """Whoever appends cannot set the head anywhere else."""
    with audit_app.app_context():
        session = get_session()
        audit.record(session, actor="max", action="user.create")
        session.commit()
        with pytest.raises(IntegrityError, match="does not follow the head"):
            session.execute(
                text(
                    "INSERT INTO audit_entries (seq, time, actor, action, outcome, target, "
                    "details, prev_hash, hash) VALUES (7, now(), 'x', 'x', 'done', '', '{}', "
                    "decode(repeat('00', 32), 'hex'), decode(repeat('11', 32), 'hex'))"
                )
            )
        session.rollback()
        audit.record(session, actor="max", action="user.update")
        session.commit()
        assert audit.status(session).entries == 2
    with audit_app.app_context(), Session(get_engine()) as session:
        assert audit.verify(session).ok


def test_db_upgrade_refuses_the_tables_of_another_role(
    audit_app: Flask, database_url: str, roles: Callable[[str], str]
) -> None:
    owner = roles(OWNER)
    audit_app.config["OWNER_DATABASE_URL"] = _as(database_url, owner)
    result = audit_app.test_cli_runner().invoke(args=["db", "upgrade"])
    assert result.exit_code != 0
    web = make_url(database_url).username
    assert f"the web tier's role {web} holds the tables, the database" in result.output
    assert "aineca-manage db handover | sudo -u postgres psql" in result.output


def test_grants_never_take_the_owners_rights(
    audit_app: Flask, database_url: str, roles: Callable[[str], str]
) -> None:
    """Granting the web tier's rights to the owner would end every audited action."""
    web = make_url(database_url).username
    runner = audit_app.test_cli_runner()
    for command, role in (("grant-web", web), ("grant-signer", web)):
        result = runner.invoke(args=["db", command, role])
        assert result.exit_code != 0, command
        assert f"{role} is the" in result.output
    owner = roles(OWNER)
    audit_app.config["OWNER_DATABASE_URL"] = _as(database_url, owner)
    result = runner.invoke(args=["db", "grant-web", owner])
    assert result.exit_code != 0
    assert f"{owner} is the owner's role" in result.output


def test_db_upgrade_says_when_roles_are_shared(audit_app: Flask) -> None:
    """One role for everything works, but is said each time."""
    result = audit_app.test_cli_runner().invoke(args=["db", "upgrade"])
    assert result.exit_code == 0
    assert "the owner uses the web tier's database role" in result.output
    assert "the signer uses the web tier's database role" in result.output


def _superuser_sql(database_url: str, sql: str) -> None:
    conninfo = make_url(database_url).set(drivername="postgresql")
    with psycopg.connect(conninfo.render_as_string(hide_password=False), autocommit=True) as db:
        db.execute(sql.encode())


def test_an_installation_owned_by_the_web_tier_is_handed_over(
    database_url: str, redis_url: str, roles: Callable[[str], str]
) -> None:
    """What the package does for an installation made before ADR 0042."""
    web, owner = roles(WEB), roles(OWNER)
    engine = create_engine(database_url)
    with engine.begin() as connection:
        connection.execute(text("DROP SCHEMA public CASCADE"))
        # As the database's owner would have it (pg_database_owner).
        connection.execute(text(f'CREATE SCHEMA public AUTHORIZATION "{web}"'))
    engine.dispose()
    # Before: the web tier made the tables, and owns them.
    before = make_app(DATABASE_URL=_as(database_url, web), REDIS_URL=redis_url)
    assert before.test_cli_runner().invoke(args=["db", "upgrade"]).exit_code == 0
    with before.app_context():
        audit.record(get_session(), actor="max", action="user.create")
        get_session().commit()
    after = make_app(
        DATABASE_URL=_as(database_url, web),
        OWNER_DATABASE_URL=_as(database_url, owner),
        REDIS_URL=redis_url,
    )
    runner = after.test_cli_runner()
    assert runner.invoke(args=["db", "upgrade"]).exit_code != 0
    handover = runner.invoke(args=["db", "handover"])
    assert handover.exit_code == 0, handover.output
    _superuser_sql(database_url, handover.output)
    engine = create_engine(database_url)
    with engine.begin() as connection:
        schema = text("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'public'")
        assert connection.execute(schema).scalar_one() == owner
        owners = connection.execute(
            text(
                "SELECT DISTINCT pg_get_userbyid(relowner) FROM pg_class "
                "WHERE relnamespace = 'public'::regnamespace"
            )
        ).scalars()
        assert set(owners) == {owner}
        functions = connection.execute(
            text(
                "SELECT DISTINCT pg_get_userbyid(proowner) FROM pg_proc "
                "WHERE pronamespace = 'public'::regnamespace"
            )
        ).scalars()
        assert set(functions) == {owner}
    engine.dispose()
    result = runner.invoke(args=["db", "upgrade"])
    assert result.exit_code == 0, result.output
    with after.app_context():
        session = get_session()
        audit.record(session, actor="max", action="user.update")
        session.commit()
        assert audit.verify(session).ok
    _denied(after, "ALTER TABLE audit_entries DISABLE TRIGGER USER", "DELETE FROM audit_entries")


def test_handover_needs_two_roles(audit_app: Flask) -> None:
    result = audit_app.test_cli_runner().invoke(args=["db", "handover"])
    assert result.exit_code != 0
    assert "set owner_database_url" in result.output


def test_signer_says_when_roles_are_shared(audit_app: Flask) -> None:
    """A signer on the web tier's role, or tables still owned by it."""
    from aineca.config import signer_database_url
    from aineca.signer.main import warn_about_roles

    settings = audit_app.config
    found = warn_about_roles(settings, signer_database_url(settings))
    assert any("the signer uses the web tier's database role" in w for w in found)
    assert any("the owner uses the web tier's database role" in w for w in found)


def test_signer_says_when_the_web_tier_owns_the_chain(
    audit_app: Flask, database_url: str, roles: Callable[[str], str]
) -> None:
    from aineca.signer.main import warn_about_roles

    owner = roles(OWNER)
    settings = {
        **audit_app.config,
        "OWNER_DATABASE_URL": _as(database_url, owner),
        "SIGNER_DATABASE_URL": _as(database_url, roles("aineca-signer-test")),
    }
    found = warn_about_roles(settings, settings["SIGNER_DATABASE_URL"])
    web = make_url(database_url).username
    assert found == [
        f"the web tier's role {web} owns the audit chain: hand the tables over "
        "(aineca-manage db handover)"
    ]
