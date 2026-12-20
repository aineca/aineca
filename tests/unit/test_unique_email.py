# SPDX-License-Identifier: GPL-3.0-or-later
"""An address its owner proved to read belongs to one account."""

from __future__ import annotations

import pytest
from alembic import command
from flask import Flask
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from aineca import signup
from aineca.auth import accounts
from aineca.cli import alembic_config
from aineca.db import get_session
from aineca.models.auth import EmailConfirmation, User
from tests.conftest import api_headers, sign_in


def _account(name: str, email: str = "") -> User:
    user, _secret = accounts.create(
        get_session(), actor="admin", username=name, roles=["subscriber"], email=email
    )
    return user


def test_a_confirmed_address_serves_one_account(db_app: Flask) -> None:
    with db_app.app_context():
        session = get_session()
        ana, other = _account("ana"), _account("other")
        accounts.confirm_email(session, ana, actor="ana", email="ana@example.org")
        with pytest.raises(accounts.AccountError) as caught:
            accounts.confirm_email(session, other, actor="other", email="Ana@Example.org")
        assert caught.value.code == "email-taken"
        with pytest.raises(accounts.AccountError):
            _account("third", "ANA@example.org")
        with pytest.raises(accounts.AccountError):
            accounts.update(
                session, other, actor="admin", acting_user=None, email="ana@example.org"
            )
        # With + it is another address, which the owner may give another account.
        accounts.confirm_email(session, other, actor="other", email="ana+admin@example.org")
        session.commit()


def test_the_database_holds_to_it(db_app: Flask) -> None:
    with db_app.app_context():
        session = get_session()
        _account("ana"), _account("other")
        session.commit()
        shared = text("UPDATE users SET email = 'ana@example.org', email_verified = now()")
        with pytest.raises(IntegrityError, match="uq_users_confirmed_email"):
            session.execute(shared)
        session.rollback()


def test_another_letter_case_stays_confirmed(db_app: Flask) -> None:
    with db_app.app_context():
        session = get_session()
        ana = _account("ana")
        accounts.confirm_email(session, ana, actor="ana", email="ana@example.org")
        accounts.update(session, ana, actor="admin", acting_user=None, email="Ana@Example.org")
        assert ana.email == "ana@example.org"
        assert ana.email_verified is not None
        accounts.update(session, ana, actor="admin", acting_user=None, email="ana@example.net")
        assert ana.email_verified is None


def test_the_account_page_refuses_a_taken_address(db_app: Flask) -> None:
    db_app.config["WTF_CSRF_ENABLED"] = False
    client = db_app.test_client()
    sign_in(db_app, client, "sam", ("subscriber",))
    with db_app.app_context():
        session = get_session()
        ana = _account("ana")
        accounts.confirm_email(session, ana, actor="ana", email="ana@example.org")
        sam = accounts.find(session, "sam")
        assert sam is not None
        row = EmailConfirmation(user_id=sam.id, email="ana@example.org", previous="", language="en")
        session.add(row)
        session.flush()
        secret = signup.new_secret(row)
        session.commit()
    response = client.post(f"/account/email/{secret}")
    assert response.status_code == 409
    assert "Another account has confirmed this address" in response.get_data(as_text=True)


def test_the_api_tells_wrong_values_from_conflicts(db_app: Flask) -> None:
    headers = api_headers(db_app, "root", ("admin",))
    client = db_app.test_client()
    with db_app.app_context():
        _account("ana")
        get_session().commit()
    wrong = client.patch("/api/v1/users/ana", json={"email": "not an address"}, headers=headers)
    assert wrong.status_code == 422
    alone = client.patch("/api/v1/users/root", json={"active": False}, headers=headers)
    assert alone.status_code == 409


def test_the_upgrade_refuses_shared_addresses(db_app: Flask) -> None:
    with db_app.app_context():
        session = get_session()
        _account("ana"), _account("other")
        session.commit()
        session.close()
        command.downgrade(alembic_config(), "0023")
        session = get_session()
        session.execute(text("UPDATE users SET email = 'ana@example.org', email_verified = now()"))
        session.commit()
        session.close()
        with pytest.raises(RuntimeError, match="share a confirmed e-mail address") as caught:
            command.upgrade(alembic_config(), "head")
        message = str(caught.value)
        assert "ana, other" in message
        fix = message[message.index("UPDATE") : message.index("; then")]
        assert fix.startswith("UPDATE users SET email_verified = NULL WHERE id IN (")
        session = get_session()
        session.execute(text(fix))
        session.commit()
        session.close()
        command.upgrade(alembic_config(), "head")
