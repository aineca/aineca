# SPDX-License-Identifier: GPL-3.0-or-later
"""Helpers for actions that two CA administrators take (ADR 0040)."""

from __future__ import annotations

from flask import Flask

from aineca import authorities, dual
from aineca.auth import accounts
from aineca.db import get_session
from aineca.models.auth import User
from aineca.profiles import store

FIRST, SECOND = "cara", "carlo"


def ca_administrator(app: Flask, username: str) -> int:
    """A CA administrator whose role the audit chain shows, given by ``admin``.

    Args:
        app: The application.
        username: The account's name; created when missing.

    Returns:
        Its number.
    """
    with app.app_context():
        session = get_session()
        user = accounts.find(session, username)
        if user is None:
            user, _secret = accounts.create(
                session, actor="admin", username=username, roles=["ca"], agreement="server"
            )
            session.commit()
        return user.id


def revoke_ca(app: Flask, name: str, reason: str = "superseded") -> None:
    """Revoke a CA as two CA administrators do: one proposes, another approves.

    Args:
        app: The application.
        name: The CA's name.
        reason: The revocation reason.
    """
    first, second = ca_administrator(app, FIRST), ca_administrator(app, SECOND)
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, name)
        assert ca is not None
        proposal = dual.propose_revocation(
            session, ca, user=session.get_one(User, first), actor=FIRST, reason=reason
        )
        session.commit()
        dual.approve(session, proposal, user=session.get_one(User, second), actor=SECOND)
        session.commit()


def allow_exception(app: Flask, name: str) -> None:
    """Have two CA administrators approve a profile's exception as it is, enabling it.

    Args:
        app: The application.
        name: The profile's name.
    """
    first, second = ca_administrator(app, FIRST), ca_administrator(app, SECOND)
    with app.app_context():
        session = get_session()
        profile = store.find(session, name)
        assert profile is not None
        proposal = dual.propose_exception(
            session,
            profile,
            user=session.get_one(User, first),
            actor=FIRST,
            base=profile.version,
            content=dict(profile.current.content),
            why="" if profile.active else "enable",
        )
        session.commit()
        dual.approve(session, proposal, user=session.get_one(User, second), actor=SECOND)
        session.commit()
