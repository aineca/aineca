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
from aineca.auth.roles import ROLES
from aineca.db import get_session
from aineca.models.audit import AuditEntry
from aineca.models.auth import EmailConfirmation, User
from aineca.profiles import ca as ca_rules
from tests.conftest import sign_in

SOURCES = Path(__file__).resolve().parents[2] / "src" / "aineca"


def _strings(node: ast.AST) -> set[object]:
    if isinstance(node, ast.Constant):
        return {node.value}
    if isinstance(node, ast.Set | ast.Tuple | ast.List):
        return {e.value for e in node.elts if isinstance(e, ast.Constant)}
    return set()


def _harmless(node: ast.Attribute, parent: ast.AST) -> bool:
    """What a view may do with ``request.method``."""
    if isinstance(parent, ast.Call) and node in parent.args:
        return True  # logged or counted
    if isinstance(parent, ast.Compare) and len(parent.ops) == 1:
        other = _strings(parent.comparators[0] if parent.left is node else parent.left)
        if isinstance(parent.ops[0], ast.Eq | ast.NotEq):
            return other in ({"POST"}, {"HEAD"})
        if isinstance(parent.ops[0], ast.In | ast.NotIn):
            return {"GET", "HEAD"} <= other
    return False


def test_views_branch_on_post() -> None:
    """Whatever uses the method compares it with POST (or HEAD with GET), or logs it.

    A view that took GET and treated anything else as a form would act on
    HEAD, which no CSRF token protects. Copies, ``.lower()`` and other forms
    are refused too, so that the rule cannot be dodged by accident.
    """
    found = []
    for path in sorted(SOURCES.rglob("*.py")):
        tree = ast.parse(path.read_text(), str(path))
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and node.attr == "method"
                and ast.unparse(node.value).endswith("request")
                and not _harmless(node, parents[node])
            ):
                found.append(f"{path.relative_to(SOURCES)}:{node.lineno}")
    assert found == []


def _audit_count(app: Flask) -> int:
    with app.app_context():
        return get_session().scalar(select(func.count()).select_from(AuditEntry)) or 0


def _routes(app: Flask) -> list[str]:
    """Pages that take GET and POST, with what their arguments can be without data."""
    paths = []
    for rule in app.url_map.iter_rules():
        if not {"GET", "POST"} <= (rule.methods or set()) or rule.rule.startswith("/api/"):
            continue
        if not rule.arguments:
            paths.append(rule.rule)
        elif rule.arguments == {"kind"}:
            paths += [rule.rule.replace("<kind>", kind) for kind in ca_rules.KINDS]
    return sorted(paths)


@pytest.mark.parametrize("signed_in", [False, True])
def test_head_does_what_get_does(db_app: Flask, signed_in: bool) -> None:
    client: FlaskClient = db_app.test_client()
    if signed_in:
        sign_in(db_app, client, roles=(*ROLES,))
    routes = _routes(db_app)
    before = _audit_count(db_app)
    shown = []
    for path in routes:
        head = client.head(path)
        get = client.get(path)
        assert head.status_code == get.status_code, path
        shown += [path] if get.status_code == 200 else []
    assert _audit_count(db_app) == before
    # The test sees the forms themselves, not only refusals.
    expected = (
        {"/ca/import", "/ca/ca-profiles/new/root", "/ca/profiles/new", "/admin/users/new"}
        | {"/my/requests/new", "/admin/audit/import"}
        if signed_in
        else {"/login"}
    )
    assert expected <= set(shown), shown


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
