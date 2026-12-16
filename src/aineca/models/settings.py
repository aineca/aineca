# SPDX-License-Identifier: GPL-3.0-or-later
"""Settings that administrators change from the web pages (ADR 0031)."""

from __future__ import annotations

import datetime
from typing import Any

from sqlalchemy import Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import DateTime

from aineca.models import Base


class Setting(Base):
    """One setting; :mod:`aineca.settings` says which exist."""

    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(Text, primary_key=True)
    value: Mapped[Any] = mapped_column(JSONB)
    updated: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
