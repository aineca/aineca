# SPDX-License-Identifier: GPL-3.0-or-later
"""E-mail addresses and names the audit chain refers to, kept where they can be erased."""

from __future__ import annotations

import json

from flask import Flask
from sqlalchemy import select, text

from aineca import audit
from aineca.audit import personal
from aineca.auth import accounts, tokens
from aineca.db import get_session
from aineca.models.audit import AuditEntry, PersonalValue
from tests.conftest import sign_in


def _entry(action: str) -> AuditEntry:
    return (
        get_session()
        .scalars(
            select(AuditEntry).where(AuditEntry.action == action).order_by(AuditEntry.seq.desc())
        )
        .first()
    )  # type: ignore[return-value]


def test_account_entries_hold_only_references(db_app: Flask) -> None:
    with db_app.app_context():
        session = get_session()
        user, _secret = accounts.create(
            session,
            actor="max",
            username="sam",
            roles=["subscriber"],
            display_name="Samuel Example",
            email="sam@example.org",
        )
        changes = accounts.update(
            session,
            user,
            actor="max",
            acting_user=None,
            display_name="Sam Example",
            email="s@example.org",
        )
        # Whoever asked for the change still sees it as it is.
        assert changes["email"] == {"before": "sam@example.org", "after": "s@example.org"}
        session.commit()
        created, updated = _entry("user.create"), _entry("user.update")
        for entry in (created, updated):
            assert "Example" not in json.dumps(entry.details)
            assert "example.org" not in json.dumps(entry.details)
        # Who did what stays in the chain.
        assert (created.target, created.details["username"]) == ("user:sam", "sam")
        assert set(created.details["email"]) == {"personal", "hmac_sha256"}
        shown = {i.ref: i.value for i in personal.reveal(session, created.details)}
        assert shown == {
            created.details["display_name"]["personal"]: "Samuel Example",
            created.details["email"]["personal"]: "sam@example.org",
        }
        shown = {i.ref: i.value for i in personal.reveal(session, updated.details)}
        assert shown == {
            updated.details["display_name"]["before"]["personal"]: "Samuel Example",
            updated.details["display_name"]["after"]["personal"]: "Sam Example",
            updated.details["email"]["before"]["personal"]: "sam@example.org",
            updated.details["email"]["after"]["personal"]: "s@example.org",
        }
        rows = session.scalars(select(PersonalValue)).all()
        assert {row.user_id for row in rows} == {user.id}
        assert audit.verify(session).ok


def test_an_empty_value_is_not_hidden(db_app: Flask) -> None:
    with db_app.app_context():
        session = get_session()
        accounts.create(session, actor="max", username="ann", roles=["subscriber"])
        session.commit()
        details = _entry("user.create").details
        assert (details["display_name"], details["email"]) == ("", "")
        assert personal.reveal(session, details) == []
        assert session.scalars(select(PersonalValue)).all() == []


def test_erased_and_altered_values(db_app: Flask) -> None:
    with db_app.app_context():
        session = get_session()
        accounts.create(
            session,
            actor="max",
            username="sam",
            roles=["subscriber"],
            display_name="Samuel Example",
            email="sam@example.org",
        )
        session.commit()
        details = _entry("user.create").details
        name, address = details["display_name"]["personal"], details["email"]["personal"]
        # Erased, or changed by whoever could write the table.
        session.execute(text("DELETE FROM audit_personal_values WHERE ref = :r"), {"r": address})
        session.commit()
        row = session.get(PersonalValue, name)
        assert row is not None
        row.value = "Someone Else"
        session.commit()
        shown = personal.reveal(session, details)
        assert {(i.ref, i.state, i.value) for i in shown} == {
            (name, "altered", None),
            (address, "erased", None),
        }
        # The chain itself is whole.
        assert audit.verify(session).ok


def test_the_entry_page_and_the_api_show_the_values(db_app: Flask) -> None:
    with db_app.app_context():
        session = get_session()
        accounts.create(
            session,
            actor="max",
            username="sam",
            roles=["subscriber"],
            display_name="Samuel Example",
            email="sam@example.org",
        )
        session.commit()
        entry = _entry("user.create")
        seq, address = entry.seq, entry.details["email"]["personal"]
    client = db_app.test_client()
    sign_in(db_app, client, "auditor1", ("auditor",))
    page = client.get(f"/admin/audit/entries/{seq}?lang=en").get_data(as_text=True)
    assert "Personal values" in page
    assert "sam@example.org" in page
    with db_app.app_context():
        session = get_session()
        auditor = accounts.find(session, "auditor1")
        assert auditor is not None
        _token, secret = tokens.create(session, auditor, "script", 1, ["auditor"])
        session.commit()
    answer = (
        db_app.test_client()
        .get(f"/api/v1/audit/entries/{seq}", headers={"Authorization": f"Bearer {secret}"})
        .get_json()
    )
    assert {"ref": address, "state": "present", "value": "sam@example.org"} in answer["personal"]
    assert "example.org" not in json.dumps(answer["details"])
    with db_app.app_context():
        session = get_session()
        session.execute(text("DELETE FROM audit_personal_values"))
        session.commit()
    page = client.get(f"/admin/audit/entries/{seq}?lang=en").get_data(as_text=True)
    assert "sam@example.org" not in page
    assert "erased" in page
