# SPDX-License-Identifier: GPL-3.0-or-later
"""Names given to tokens and keys, and the mail server's login, kept apart."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from alembic import command
from flask import Flask
from sqlalchemy import select, text

from aineca import audit, settings, tokennames
from aineca.audit import personal
from aineca.auth import accounts, tokens
from aineca.cli import alembic_config, owner_engine
from aineca.db import get_session
from aineca.models.audit import AuditEntry, PersonalValue
from aineca.models.auth import ApiToken, TokenName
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


def test_the_fields_agree_everywhere() -> None:
    """Each field kept apart is allowed by the table and has a label on the page."""
    fields = {name for names in personal.PLACES.values() for name in names}
    assert fields == set(personal.FIELDS)
    [check] = [
        constraint.sqltext.text  # type: ignore[attr-defined]
        for constraint in PersonalValue.__table__.constraints
        if constraint.name and str(constraint.name).endswith("field")
    ]
    assert set(re.findall(r"'([a-z_]+)'", check)) == fields
    page = (Path(personal.__file__).parent.parent / "templates/audit/entry.html").read_text()
    [labels] = re.findall(r"set field_labels = \{(.*?)\} %\}", page)
    assert set(re.findall(r'"([a-z_]+)": _\(', labels)) == fields


def test_only_the_mail_server_setting_keeps_a_login_apart(db_app: Flask) -> None:
    """Another setting's ``username`` is not the mail server's: it stays."""
    with db_app.app_context():
        session = get_session()
        other = {"username": "sam", "sender": "x@example.org"}
        assert settings._details(session, "elsewhere", None, other) == {
            "before": None,
            "after": other,
        }
        kept = settings._details(session, settings.MAIL_SERVER, None, other)
        assert "sam" not in json.dumps(kept)
        session.rollback()


def test_a_token_name_is_given_once(db_app: Flask) -> None:
    """The log tells tokens apart by their names: an account never reuses one."""
    token_id, _secret = _sam_with_a_token(db_app)
    with db_app.app_context():
        session = get_session()
        sam = accounts.find(session, "sam")
        assert sam is not None
        # What a reader of the log could not tell apart is the same name.
        for same in (
            "SAMUEL'S LAPTOP",
            "Samuel's  laptop",
            "\uff33amuel's laptop",  # full width
            "S\u0430muel's laptop",  # Cyrillic a
        ):
            with pytest.raises(tokens.NameTakenError):
                tokens.create(session, sam, same, 1, ["auditor"])
        # Nothing else was refused or left half done.
        assert session.is_active
        # Gone, its name stays taken.
        session.delete(session.get(ApiToken, token_id))
        session.commit()
        with pytest.raises(tokens.NameTakenError):
            tokens.create(session, sam, "Samuel's laptop", 1, ["auditor"])
        session.rollback()
        # Another account may use it.
        ann, _secret = accounts.create(session, actor="max", username="ann", roles=["auditor"])
        tokens.create(session, ann, "Samuel's laptop", 1, ["auditor"])
        session.commit()


def test_the_account_page_refuses_a_name_given_before(db_app: Flask) -> None:
    db_app.config["WTF_CSRF_ENABLED"] = False
    client = db_app.test_client()
    sign_in(db_app, client, "max", ("auditor",))
    form = {"name": "script", "days": "30", "roles": ["auditor"]}
    assert client.post("/account/tokens", data=form).status_code == 200
    again = client.post("/account/tokens", data=form | {"name": "Script"})
    assert again.status_code == 400
    assert "You already gave a token this name, or one" in again.get_data(as_text=True)


def test_names_of_past_tokens_are_taken_on_upgrade(db_app: Flask) -> None:
    """Entries written before this version held the names in clear: kept from them."""
    _sam_with_a_token(db_app)
    with db_app.app_context():
        session = get_session()
        audit.record(
            session,
            actor="sam",
            action="auth.token.create",
            target="user:sam",
            details={"name": "Old script", "expires": "x", "roles": ["auditor"]},
        )
        # One kept apart by reference, its token revoked since.
        sam = accounts.find(session, "sam")
        assert sam is not None
        tokens.create(session, sam, "Hidden script", 1, ["auditor"])
        audit.record(
            session,
            actor="sam",
            action="auth.token.create",
            target="user:sam",
            details=personal.apart(
                session, "auth.token.create", {"name": "Hidden script"}, user_id=sam.id
            ),
        )
        session.execute(text("DELETE FROM api_tokens WHERE name = 'Hidden script'"))
        session.commit()
        session.close()
        command.downgrade(alembic_config(), "0022")
        command.upgrade(alembic_config(), "head")
        session = get_session()
        sam = accounts.find(session, "sam")
        assert sam is not None
        taken = set(session.scalars(select(TokenName.digest).where(TokenName.user_id == sam.id)))
        names = ("Old script", "Samuel's laptop", "Hidden script")
        assert taken == {tokennames.name_digest(sam.id, name) for name in names}


def test_a_token_name_must_show_something(db_app: Flask) -> None:
    """A blank actor in the audit log would tell nothing."""
    db_app.config["WTF_CSRF_ENABLED"] = False
    client = db_app.test_client()
    sign_in(db_app, client, "max", ("auditor",))
    form = {"name": "\u3164\ufe0f", "days": "30", "roles": ["auditor"]}
    assert client.post("/account/tokens", data=form).status_code == 400
    with db_app.app_context():
        max_ = accounts.find(get_session(), "max")
        assert max_ is not None
        assert list(max_.tokens) == []
        with pytest.raises(ValueError, match="show something"):
            tokens.create(get_session(), max_, "\u3164", 1, ["auditor"])
