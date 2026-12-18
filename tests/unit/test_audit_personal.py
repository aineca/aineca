# SPDX-License-Identifier: GPL-3.0-or-later
"""E-mail addresses and names the audit chain refers to, kept where they can be erased."""

from __future__ import annotations

import json

import pytest
from alembic import command
from flask import Flask
from sqlalchemy import select, text

from aineca import audit
from aineca.audit import personal
from aineca.auth import accounts, tokens
from aineca.cli import alembic_config, owner_engine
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
        shown = {i.ref: i.value for i in personal.reveal(session, created.action, created.details)}
        assert shown == {
            created.details["display_name"]["personal"]: "Samuel Example",
            created.details["email"]["personal"]: "sam@example.org",
        }
        shown = {i.ref: i.value for i in personal.reveal(session, updated.action, updated.details)}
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
        assert personal.reveal(session, "user.create", details) == []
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
        shown = personal.reveal(session, "user.create", details)
        assert {(i.ref, i.state, i.value) for i in shown} == {
            (name, "altered", None),
            (address, "erased", None),
        }
        # The chain itself is whole.
        assert audit.verify(session).ok
        seq = _entry("user.create").seq
    client = db_app.test_client()
    sign_in(db_app, client, "auditor1", ("auditor",))
    page = client.get(f"/admin/audit/entries/{seq}?lang=en").get_data(as_text=True)
    assert '<strong class="outcome outcome--failed">altered: no longer the value' in page
    assert "Someone Else" not in page
    with db_app.app_context():
        session = get_session()
        auditor = accounts.find(session, "auditor1")
        assert auditor is not None
        _token, secret = tokens.create(session, auditor, "script", 1, ["auditor"])
        session.commit()
    answer = client.get(
        f"/api/v1/audit/entries/{seq}", headers={"Authorization": f"Bearer {secret}"}
    ).get_json()
    assert {(i["field"], i["state"], i["value"]) for i in answer["personal"]} == {
        ("display_name", "altered", None),
        ("email", "erased", None),
    }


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
    assert '<td data-label="Field">E-mail address</td>' in page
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
    assert {
        "field": "email",
        "when": "",
        "ref": address,
        "state": "present",
        "value": "sam@example.org",
    } in answer["personal"]
    assert "example.org" not in json.dumps(answer["details"])
    # The list reads the values of all its entries at once, the same.
    listed = (
        db_app.test_client()
        .get("/api/v1/audit/entries?limit=50", headers={"Authorization": f"Bearer {secret}"})
        .get_json()
    )
    [same] = [item for item in listed if item["seq"] == seq]
    assert same["personal"] == answer["personal"]
    with db_app.app_context():
        assert get_session().get(PersonalValue, address).field == "email"  # type: ignore[union-attr]
    with db_app.app_context():
        session = get_session()
        session.execute(text("DELETE FROM audit_personal_values"))
        session.commit()
    page = client.get(f"/admin/audit/entries/{seq}?lang=en").get_data(as_text=True)
    assert "sam@example.org" not in page
    assert "<em>erased</em>" in page


def test_only_its_own_markers_are_read(db_app: Flask) -> None:
    """Details others wrote, such as an imported log's lines, are not looked into."""
    with db_app.app_context():
        session = get_session()
        accounts.create(
            session, actor="max", username="sam", roles=["subscriber"], email="sam@example.org"
        )
        session.commit()
        real = _entry("user.create").details["email"]
        for action, details in (
            # A copy of a real reference, under another action.
            ("offline.key.generate", {"email": real}),
            # Malformed: neither a reference nor an HMAC of this code's form.
            ("user.update", {"email": {"personal": real["personal"], "hmac_sha256": "é"}}),
            ("user.update", {"email": {"personal": "../x", "hmac_sha256": "00" * 32}}),
            ("user.update", {"elsewhere": real}),
        ):
            entry = audit.record(session, actor="max", action=action, details=details)
            assert personal.reveal(session, entry.action, entry.details) == []
        session.commit()
        seq = entry.seq
    client = db_app.test_client()
    sign_in(db_app, client, "auditor1", ("auditor",))
    assert client.get(f"/admin/audit/entries/{seq}").status_code == 200


def test_going_back_does_not_erase_values(db_app: Flask) -> None:
    """Dropping the table would erase what the chain refers to, unrecorded."""
    with db_app.app_context():
        session = get_session()
        accounts.create(
            session, actor="max", username="sam", roles=["subscriber"], email="sam@example.org"
        )
        session.commit()
        session.close()
        with pytest.raises(RuntimeError, match="would erase them"):
            command.downgrade(alembic_config(), "0019")
        assert get_session().scalar(select(PersonalValue.value)) == "sam@example.org"
        get_session().close()
        with owner_engine().begin() as connection:
            connection.execute(text("DELETE FROM audit_personal_values"))
        command.downgrade(alembic_config(), "0019")
        command.upgrade(alembic_config(), "head")


def test_a_list_read_before_does_not_hide_values(db_app: Flask) -> None:
    """What a list read is not taken as all there is, for a later entry."""
    with db_app.app_context():
        session = get_session()
        accounts.create(
            session, actor="max", username="sam", roles=["subscriber"], email="sam@example.org"
        )
        session.commit()
        entry = _entry("user.create")
        assert personal.reveal(session, entry.action, entry.details, {})[0].state == "present"
        erased = {entry.details["email"]["personal"]: None}
        assert personal.reveal(session, entry.action, entry.details, erased)[0].state == "erased"
