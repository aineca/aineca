# SPDX-License-Identifier: GPL-3.0-or-later
"""Database engine and per-request sessions (SQLAlchemy 2)."""

from __future__ import annotations

from dataclasses import dataclass

from flask import Flask, current_app, g
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker

EXTENSION = "aineca.db"


class DatabaseNotConfiguredError(RuntimeError):
    """Raised when the database is used without ``DATABASE_URL``."""


@dataclass
class _State:
    """The engine and session factory, created on first use."""

    engine: Engine | None = None
    factory: sessionmaker[Session] | None = None


def _engine_for(app: Flask) -> Engine:
    """Return the application's engine, creating it on first use.

    Args:
        app: The application.

    Returns:
        The engine.

    Raises:
        DatabaseNotConfiguredError: If ``DATABASE_URL`` is empty.
    """
    state: _State = app.extensions[EXTENSION]
    if state.engine is None:
        url = app.config["DATABASE_URL"]
        if not url:
            raise DatabaseNotConfiguredError("DATABASE_URL is not set")
        state.engine = create_engine(url, pool_pre_ping=True)
        state.factory = sessionmaker(state.engine, expire_on_commit=False)
    return state.engine


def get_engine() -> Engine:
    """Return the current application's engine.

    Returns:
        The engine.
    """
    return _engine_for(current_app)


def get_session() -> Session:
    """Return the session bound to the current request, opening it if needed.

    Returns:
        A session closed automatically at the end of the request.
    """
    if "db_session" not in g:
        _engine_for(current_app)
        state: _State = current_app.extensions[EXTENSION]
        if state.factory is None:  # pragma: no cover (set with the engine)
            raise DatabaseNotConfiguredError("no session factory")
        g.db_session = state.factory()
    session: Session = g.db_session
    return session


def check() -> bool:
    """Tell whether the database answers.

    Returns:
        ``True`` if ``SELECT 1`` succeeds.
    """
    try:
        with get_engine().connect() as connection:
            connection.execute(text("SELECT 1"))
    except DatabaseNotConfiguredError:
        current_app.logger.warning("database health check failed: DATABASE_URL is not set")
        return False
    except Exception:  # any failure means "not healthy"
        current_app.logger.warning("database health check failed", exc_info=True)
        return False
    return True


def _close_session(_exc: BaseException | None) -> None:
    """Close the request's session, if one was opened.

    Args:
        _exc: The exception that ended the request, if any.
    """
    session = g.pop("db_session", None)
    if session is not None:
        session.close()


def init_app(app: Flask) -> None:
    """Register the database extension and its CLI commands.

    Args:
        app: The application.
    """
    from aineca.cli import audit_cli, db_cli, user_cli  # noqa: PLC0415

    app.extensions[EXTENSION] = _State()
    app.teardown_appcontext(_close_session)
    app.cli.add_command(db_cli)
    app.cli.add_command(audit_cli)
    app.cli.add_command(user_cli)
