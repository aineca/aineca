# SPDX-License-Identifier: GPL-3.0-or-later
"""Names given to tokens and keys, and the mail server's login, kept apart."""

from __future__ import annotations

import json

import pytest
from alembic import command
from flask import Flask
from sqlalchemy import select, text

from aineca import audit, settings
from aineca.audit import personal
from aineca.auth import accounts, tokens
from aineca.cli import alembic_config, owner_engine
from aineca.db import get_session
from aineca.models.audit import AuditEntry, PersonalValue
from tests.conftest import sign_in


def _last(action: str) -> AuditEntry:
    found = get_session().scalars(
        select(AuditEntry).where(AuditEntry.action == action).order_by(AuditEntry.seq.desc())
    )
    return found.first()  # type: ignore[return-value]


def _sam_with_a_token(app: Flask) -> tuple[int, str]:
    with app.app_context():
        session = get_session()
        sam, _secret = accounts.create(
            session, actor="max", username="sam", roles=["auditor"], email="sam@example.org"
        )
        token, secret = tokens.create(session, sam, "Samuel's laptop", 1, ["auditor"])
        session.commit()
        return token.id, secret


def test_an_administrator_revokes_a_token(db_app: Flask) -> None:
    db_app.config["WTF_CSRF_ENABLED"] = False
    token_id, _secret = _sam_with_a_token(db_app)
    admin = db_app.test_client()
    sign_in(db_app, admin, "root", ("admin",))
    assert admin.post(f"/admin/users/sam/tokens/{token_id}/revoke").status_code == 303
    with db_app.app_context():
        entry = _last("auth.token.revoke")
        assert "laptop" not in json.dumps(entry.details)
        [shown] = personal.reveal(get_session(), entry.action, entry.details)
        assert (shown.field, shown.value) == ("name", "Samuel's laptop")
        row = get_session().get(PersonalValue, shown.ref)
        assert row is not None
        assert row.user_id == accounts.find(get_session(), "sam").id  # type: ignore[union-attr]


def test_a_token_revoked_through_the_api(db_app: Flask) -> None:
    token_id, secret = _sam_with_a_token(db_app)
    answer = db_app.test_client().delete(
        f"/api/v1/me/tokens/{token_id}",
        headers={"Authorization": f"Bearer {secret}"},
        content_type="application/json",
    )
    assert answer.status_code == 204
    with db_app.app_context():
        entry = _last("auth.token.revoke")
        assert "laptop" not in json.dumps(entry.details)
        [shown] = personal.reveal(get_session(), entry.action, entry.details)
        assert shown.value == "Samuel's laptop"


def test_other_settings_and_other_names_stay_in_the_chain(db_app: Flask) -> None:
    """Only the places this code keeps apart are: a CA's name is no person's."""
    with db_app.app_context():
        session = get_session()
        settings.change(session, actor="tests", key=settings.SELF_APPROVAL, value=True)
        session.commit()
        entry = _last("settings.change")
        assert entry.details == {"before": False, "after": True}
        details = {"name": "Issuing CA", "username": "sam"}
        assert personal.apart(session, "ca.update", details, user_id=None) == details
        # A user name says who did what: it stays.
        kept = personal.apart(session, "user.create", details, user_id=None)
        assert kept["username"] == "sam"
        assert personal.reveal(session, "ca.update", kept) == []


def test_going_back_does_not_erase_names(db_app: Flask) -> None:
    _sam_with_a_token(db_app)
    with db_app.app_context():
        session = get_session()
        sam = accounts.find(session, "sam")
        assert sam is not None
        [token] = sam.tokens
        session.delete(token)
        audit.record(
            session,
            actor="sam",
            action="auth.token.revoke",
            target="user:sam",
            details=personal.apart(
                session, "auth.token.revoke", {"name": token.name}, user_id=sam.id
            ),
        )
        session.commit()
        session.close()
        with pytest.raises(RuntimeError, match="would erase them"):
            command.downgrade(alembic_config(), "0021")
        with owner_engine().begin() as connection:
            connection.execute(text("DELETE FROM audit_personal_values WHERE field = 'name'"))
        command.downgrade(alembic_config(), "0021")
        command.upgrade(alembic_config(), "head")
