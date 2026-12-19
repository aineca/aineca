# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path

import pytest
from flask import Flask
from sqlalchemy import text

from aineca import db
from tests.conftest import gunicorn_arbiter, make_app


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
    from alembic.script import ScriptDirectory

    from aineca.cli import alembic_config

    app = make_app(DATABASE_URL=database_url)
    with app.app_context():
        head = ScriptDirectory.from_config(alembic_config()).get_current_head()
    assert head
    runner = app.test_cli_runner()
    result = runner.invoke(args=["db", "upgrade"])
    assert result.exit_code == 0, result.output
    assert f"the database is up to date ({head})" in result.output
    result = runner.invoke(args=["db", "current"])
    assert result.exit_code == 0, result.output
    assert f"{head} (head)" in result.output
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


def test_what_grows_with_use_is_indexed(db_app: Flask) -> None:
    from aineca.db import get_engine

    with db_app.app_context(), get_engine().connect() as connection:
        found = set(connection.scalars(text("SELECT indexname FROM pg_indexes")))
    assert {
        "ix_certificate_requests_profile_id",
        "ix_certificates_serial",
        "ix_certificates_revoked",
        "ix_certificates_authority_id_not_after",
    } <= found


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


def _set_revision(app: Flask, revision: str | None) -> None:
    with app.app_context(), db.get_engine().begin() as connection:
        connection.execute(text("DELETE FROM alembic_version"))
        if revision:
            connection.execute(text("INSERT INTO alembic_version VALUES (:v)"), {"v": revision})


def test_db_status_says_when_migrations_wait(db_app: Flask) -> None:
    """The package stops the services on 3 and 4, rather than run code on another schema."""
    runner = db_app.test_cli_runner()
    result = runner.invoke(args=["db", "status"])
    assert (result.exit_code, "up to date" in result.output) == (0, True)
    with db_app.app_context(), db.get_engine().connect() as connection:
        head = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    try:
        _set_revision(db_app, "0001")
        result = runner.invoke(args=["db", "status"])
        assert result.exit_code == 3, result.output
        assert f"the database is at 0001; this version needs {head}" in result.output
        assert "run aineca-manage db upgrade" in result.output
        _set_revision(db_app, None)
        result = runner.invoke(args=["db", "status"])
        assert (result.exit_code, "at no schema" in result.output) == (3, True)
        # Going back to an earlier package: migrating would not help.
        _set_revision(db_app, "9999_later")
        result = runner.invoke(args=["db", "status"])
        assert result.exit_code == 4, result.output
        assert "from a later version of AINECA" in result.output
        assert "db upgrade" not in result.output
    finally:
        _set_revision(db_app, head)
    assert runner.invoke(args=["db", "status"]).exit_code == 0
    db_app.config["OWNER_DATABASE_URL"] = "postgresql+psycopg://nobody@127.0.0.1:1/aineca"
    result = runner.invoke(args=["db", "status"])
    assert result.exit_code == 1
    assert "could not be read" in result.output
    assert "Traceback" not in result.output


def test_services_will_not_start_on_another_schema(
    db_app: Flask, caplog: pytest.LogCaptureFixture
) -> None:
    from aineca.schema import refuse_another_schema

    url = db_app.config["DATABASE_URL"]
    refuse_another_schema("aineca-web", url)
    refuse_another_schema("aineca-web", "")
    with db_app.app_context(), db.get_engine().connect() as connection:
        head = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    try:
        for revision, words in (("0001", "db upgrade"), ("9999_later", "later version")):
            _set_revision(db_app, revision)
            with pytest.raises(SystemExit, match=f"^aineca-web: the database is at .*{words}"):
                refuse_another_schema("aineca-web", url)
    finally:
        _set_revision(db_app, head)
    # Out of reach: said, as at any other moment, and the service starts.
    refuse_another_schema("aineca-web", "postgresql+psycopg://nobody@127.0.0.1:1/aineca")
    assert "aineca-web: the database's schema could not be checked" in caplog.text


def test_each_service_checks_the_schema(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib
    import sys

    from rq import Worker

    from aineca import gunicorn_conf, schema
    from aineca.jobs import worker

    config = tmp_path / "aineca.toml"
    config.write_text(
        'mtls_bind = "[::]:8443"\n'
        'mtls_cert_path = "/etc/aineca/mtls/cert.pem"\n'
        'mtls_client_ca_path = "/etc/aineca/mtls/client-ca.pem"\n'
        'mtls_key_path = "/etc/aineca/mtls/key.pem"\n'
    )
    monkeypatch.setenv("AINECA_CONFIG", str(config))
    # Read with these settings, and forgotten afterwards as in the other tests.
    monkeypatch.delitem(sys.modules, "aineca.gunicorn_mtls_conf", raising=False)
    gunicorn_mtls_conf = importlib.import_module("aineca.gunicorn_mtls_conf")
    monkeypatch.setitem(sys.modules, "aineca.gunicorn_mtls_conf", gunicorn_mtls_conf)
    url = "postgresql+psycopg://aineca@/aineca"
    monkeypatch.setenv("AINECA_DATABASE_URL", url)
    monkeypatch.setenv("AINECA_SECRET_KEY", "x" * 32)
    monkeypatch.delenv("PROMETHEUS_MULTIPROC_DIR", raising=False)
    for module in (gunicorn_conf, gunicorn_mtls_conf, worker):
        monkeypatch.setattr(module, "refuse_open_valkey", lambda _n: None, raising=False)
    monkeypatch.setattr(worker, "check_closed", lambda _u: None)
    monkeypatch.setattr(Worker, "work", lambda *_a, **_k: pytest.fail("the worker started"))
    checked: list[tuple[str, str]] = []

    def refuse(name: str, database_url: str) -> None:
        checked.append((name, database_url))
        raise SystemExit(name)

    monkeypatch.setattr(schema, "refuse_another_schema", refuse)
    for start in (
        lambda: gunicorn_conf.on_starting(gunicorn_arbiter()),
        lambda: gunicorn_mtls_conf.on_starting(gunicorn_arbiter()),
        lambda: worker.main([]),
    ):
        with pytest.raises(SystemExit):
            start()
    assert checked == [("aineca-web", url), ("aineca-mtls", url), ("aineca-worker", url)]


def test_the_schema_check_does_not_wait_long(monkeypatch: pytest.MonkeyPatch) -> None:
    """Less than systemd waits for a service to start, unless the URL says otherwise."""
    from aineca import schema

    made: list[dict[str, object]] = []
    monkeypatch.setattr(schema, "create_engine", lambda _url, **options: made.append(options))
    schema.connect("postgresql+psycopg://aineca@192.0.2.1/aineca")
    schema.connect("postgresql+psycopg://aineca@192.0.2.1/aineca?connect_timeout=30")
    monkeypatch.setenv("PGCONNECT_TIMEOUT", "20")
    schema.connect("postgresql+psycopg://aineca@192.0.2.1/aineca")
    # Not without end, nor a word that would refuse the service.
    for value in ("0", "soon"):
        monkeypatch.setenv("PGCONNECT_TIMEOUT", value)
        schema.connect("postgresql+psycopg://aineca@192.0.2.1/aineca")
    assert made == [
        {"connect_args": {"connect_timeout": 5}},
        {"connect_args": {}},
        {"connect_args": {}},
        {"connect_args": {"connect_timeout": 5}},
        {"connect_args": {"connect_timeout": 5}},
    ]


def test_a_database_that_will_not_say_stops_the_service(
    db_app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a database out of reach lets a service start unchecked."""
    from sqlalchemy.exc import ProgrammingError

    from aineca import schema

    class DeniedError(Exception):
        sqlstate = "42501"

    def denied(_engine: object) -> None:
        raise ProgrammingError("SELECT", {}, DeniedError("permission denied for table x"))

    monkeypatch.setattr(schema, "read", denied)
    with pytest.raises(
        SystemExit, match="aineca-web: the database's schema could not be checked"
    ) as refused:
        schema.refuse_another_schema("aineca-web", db_app.config["DATABASE_URL"])
    # A role without its rights: the command that gives them.
    assert "aineca-manage db upgrade gives each role its rights" in str(refused.value.code)


def test_the_checkpoint_timer_waits_for_the_migrations(db_app: Flask) -> None:
    with db_app.app_context(), db.get_engine().connect() as connection:
        head = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    runner = db_app.test_cli_runner()
    try:
        _set_revision(db_app, "0001")
        result = runner.invoke(args=["audit", "checkpoint", "--if-unsigned"])
        assert result.exit_code != 0
        assert "aineca-manage audit checkpoint: the database is at 0001" in str(result.exception)
    finally:
        _set_revision(db_app, head)
