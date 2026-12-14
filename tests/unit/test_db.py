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
    assert "0001 (head)" in result.output
    with app.app_context():
        session = db.get_session()
        assert session is db.get_session()  # one session per request
        assert session.execute(text("SELECT 1")).scalar_one() == 1
        assert db.check() is True
