# SPDX-License-Identifier: GPL-3.0-or-later
"""Command-line tools added to ``flask --app aineca``."""

from __future__ import annotations

import sys

import click
from alembic import command
from alembic.config import Config
from flask import current_app
from flask.cli import AppGroup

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
