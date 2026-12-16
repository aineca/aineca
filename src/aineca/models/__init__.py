# SPDX-License-Identifier: GPL-3.0-or-later
"""SQLAlchemy 2 models.

Importing this package registers every table on :data:`Base.metadata`.
"""

from __future__ import annotations

from sqlalchemy import MetaData
from sqlalchemy.orm import DeclarativeBase

# Stable constraint names, so Alembic migrations are reproducible.
NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Base class of every AINECA model."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


# Registered on Base.metadata by import, for Alembic and the tests.
from aineca.models import audit, auth, pki, ra, settings, status  # noqa: E402

__all__ = ["NAMING_CONVENTION", "Base", "audit", "auth", "pki", "ra", "settings", "status"]
