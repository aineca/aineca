# SPDX-License-Identifier: GPL-3.0-or-later
"""HEAD asks for what GET would show, and never does what POST does.

Flask answers HEAD with the view of GET, and Flask-WTF checks the CSRF token
on POST only: a view that took every method but GET for a POST would act on a
HEAD that no token protects.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import func, select

from aineca import signup
from aineca.auth import accounts
from aineca.db import get_session
from aineca.models.audit import AuditEntry
from aineca.models.auth import EmailConfirmation, User
from tests.conftest import sign_in

SOURCES = Path(__file__).resolve().parents[2] / "src" / "aineca"


def _compares_method_with_get(node: ast.AST) -> bool:
    if not isinstance(node, ast.Compare) or len(node.ops) != 1:
        return False
    left, right = node.left, node.comparators[0]
    names = {ast.unparse(left), ast.unparse(right)}
    return "request.method" in names and "'GET'" in names


def test_views_branch_on_post() -> None:
    """A view that takes both asks whether the method is POST, not GET."""
    found = [
        f"{path.relative_to(SOURCES)}:{node.lineno}"
        for path in sorted(SOURCES.rglob("*.py"))
        for node in ast.walk(ast.parse(path.read_text(), str(path)))
        if _compares_method_with_get(node)
    ]
    assert found == []


def _audit_count(app: Flask) -> int:
    with app.app_context():
        return get_session().scalar(select(func.count()).select_from(AuditEntry)) or 0


def _routes(app: Flask) -> list[str]:
    """Paths of the routes that take GET and POST and need no argument."""
    return sorted(
        rule.rule
        for rule in app.url_map.iter_rules()
        if {"GET", "POST"} <= (rule.methods or set()) and not rule.arguments
    )


@pytest.mark.parametrize("signed_in", [False, True])
def test_head_does_what_get_does(db_app: Flask, signed_in: bool) -> None:
    client: FlaskClient = db_app.test_client()
    if signed_in:
        sign_in(db_app, client)
    routes = _routes(db_app)
    assert "/login" in routes
    before = _audit_count(db_app)
    for path in routes:
        head = client.head(path)
        get = client.get(path)
        assert head.status_code == get.status_code, path
    assert _audit_count(db_app) == before


def test_head_on_a_link_changes_nothing(db_app: Flask) -> None:
    """Links sent by mail: an address to confirm, an account to set up."""
    client = db_app.test_client()
    uid = sign_in(db_app, client, "lea", roles=())
    with db_app.app_context():
        session = get_session()
        user = session.get(User, uid)
        assert user is not None
        confirmation = EmailConfirmation(
            user_id=uid, email="lea@example.org", previous="", language="en"
        )
        session.add(confirmation)
        email = signup.new_secret(confirmation)
        setup = accounts.new_setup_secret(user)
        session.commit()
    before = _audit_count(db_app)
    # The setup link is for someone who is not signed in.
    for path, browser in (
        (f"/account/email/{email}", client),
        (f"/setup/{setup}", db_app.test_client()),
    ):
        head, get = browser.head(path), browser.get(path)
        assert (head.status_code, get.status_code) == (200, 200), path
    with db_app.app_context():
        user = get_session().get(User, uid)
        assert user is not None
        assert user.email != "lea@example.org"
    assert _audit_count(db_app) == before
