# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import pytest
from flask import Flask
from sqlalchemy import text

from aineca import db
from tests.conftest import make_app


def test_unconfigured_database(app: Flask) -> None:
    with app.app_context():
        with pytest.raises(db.DatabaseNotConfiguredError):
            db.get_session()
        assert db.check() is False


def test_unreachable_database() -> None:
    app = make_app(DATABASE_URL="postgresql+psycopg://nobody@127.0.0.1:1/none")
    with app.app_context():
        assert db.check() is False


@pytest.mark.services
def test_session_and_migrations(database_url: str) -> None:
    app = make_app(DATABASE_URL=database_url)
    runner = app.test_cli_runner()
    result = runner.invoke(args=["db", "upgrade"])
    assert result.exit_code == 0, result.output
    result = runner.invoke(args=["db", "current"])
    assert result.exit_code == 0, result.output
    assert "0020 (head)" in result.output
    with app.app_context():
        session = db.get_session()
        assert session is db.get_session()  # one session per request
        assert session.execute(text("SELECT 1")).scalar_one() == 1
        assert db.check() is True


def test_migrations_match_the_models(db_app: Flask) -> None:
    """Alembic's migrations build exactly the tables the models describe."""
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    from aineca.db import get_engine
    from aineca.models import Base

    with db_app.app_context(), get_engine().connect() as connection:
        assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []


def test_migrations_check_what_the_models_check(db_app: Flask) -> None:
    """The CHECK constraints, which compare_metadata does not see, match too."""
    from aineca.db import get_engine
    from aineca.models import Base

    checks = text(
        "SELECT c.relname, k.conname, pg_get_constraintdef(k.oid) FROM pg_constraint k"
        " JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace"
        " WHERE k.contype = 'c' AND n.nspname = :schema"
    )
    with db_app.app_context(), get_engine().connect() as connection:
        migrated = set(connection.execute(checks, {"schema": "public"}))
        connection.execute(text("CREATE SCHEMA models_only"))
        Base.metadata.create_all(
            connection.execution_options(schema_translate_map={None: "models_only"})
        )
        modelled = set(connection.execute(checks, {"schema": "models_only"}))
        connection.rollback()
    assert modelled
    assert migrated == modelled


def test_db_status_says_when_migrations_wait(db_app: Flask) -> None:
    """The package stops the services on 3, rather than run new code on the old schema."""
    runner = db_app.test_cli_runner()
    result = runner.invoke(args=["db", "status"])
    assert (result.exit_code, "up to date" in result.output) == (0, True)
    with db_app.app_context(), db.get_engine().begin() as connection:
        head = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
        connection.execute(text("UPDATE alembic_version SET version_num = '0001'"))
    result = runner.invoke(args=["db", "status"])
    assert result.exit_code == 3, result.output
    assert f"the database is at 0001; this version needs {head}" in result.output
    assert "aineca-manage db upgrade" in result.output
    with db_app.app_context(), db.get_engine().begin() as connection:
        connection.execute(text("DELETE FROM alembic_version"))
    result = runner.invoke(args=["db", "status"])
    assert (result.exit_code, "at no schema" in result.output) == (3, True)
    with db_app.app_context(), db.get_engine().begin() as connection:
        connection.execute(text("INSERT INTO alembic_version VALUES (:v)"), {"v": head})
    assert runner.invoke(args=["db", "status"]).exit_code == 0
