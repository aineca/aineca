# SPDX-License-Identifier: GPL-3.0-or-later
"""Who may make a CA administrator, or reset one (A2-H3).

The role is given, and a CA administrator reset, only on the server or with
the agreement of a CA administrator in place; an administrator never changes
their own roles.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Iterator
from typing import Any

import pytest
from cryptography import x509
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select

from aineca import authorities, dual, nominations
from aineca.audit import chain
from aineca.auth import accounts, totp
from aineca.db import get_session
from aineca.jobs import mail as mail_jobs
from aineca.models.audit import AuditEntry
from aineca.models.ra import Proposal
from aineca.models.status import CRL
from tests.conftest import api_headers, sign_in
from tests.dual import FIRST, SECOND, ca_administrator
from tests.registration import SignerStore, install, publish, signer_store
from tests.smtp import mail_server, run_jobs, use

pytestmark = pytest.mark.services
PASSWORD = "correct horse battery staple"
TARGET = "issuing-classical"


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SignerStore]:
    with signer_store(tmp_path_factory.mktemp("signer") / "store") as made:
        yield made


@pytest.fixture
def app(db_app: Flask, keys: SignerStore) -> Flask:
    db_app.config["WTF_CSRF_ENABLED"] = False  # the pages' own tests check it
    install(db_app, keys)
    return db_app


def _secret(link: str) -> str:
    found = re.search(r"/setup/([A-Za-z0-9_-]+)", link)
    assert found, link
    return found.group(1)


def _seed_from(html: str) -> bytes:
    text = re.search(r'<code class="hash">([A-Z2-7 ]+)</code>', html)
    assert text
    raw = text.group(1).replace(" ", "")
    return base64.b32decode(raw + "=" * (-len(raw) % 8))


def _set_up(app: Flask, link: str) -> FlaskClient:
    """Whoever holds a setup link opens the account, and is signed in."""
    secret, client = _secret(link), app.test_client()
    response = client.post(f"/setup/{secret}", data={"password": PASSWORD, "confirm": PASSWORD})
    assert response.status_code == 302
    seed = _seed_from(client.get(f"/setup/{secret}/factor").get_data(as_text=True))
    code = totp.code_at(seed, totp.current_step())
    assert client.post(f"/setup/{secret}/totp", data={"code": code}).status_code == 302
    return client


def _revoke_with(app: Flask, first: FlaskClient, second: FlaskClient) -> None:
    """One account proposes to revoke the CA, the other approves, then the signers publish."""
    first.post(
        f"/ca/authorities/{TARGET}/revoke", data={"confirm": TARGET, "reason": "ca_compromise"}
    )
    page = second.get("/ca/proposals").get_data(as_text=True)
    for number in re.findall(r"/ca/proposals/(\d+)/approve", page):
        second.post(f"/ca/proposals/{number}/approve", data={"confirm": TARGET})


def _revoked(app: Flask, keys: SignerStore) -> tuple[bool, bool]:
    """Whether the CA is revoked, and whether its issuer's CRL lists it."""
    publish(app, keys.store)
    with app.app_context():
        session = get_session()
        ca, root = authorities.find(session, TARGET), authorities.find(session, "root-classical")
        assert ca is not None
        assert root is not None
        der = session.scalars(
            select(CRL.crl).where(CRL.authority_id == root.id).order_by(CRL.number.desc())
        ).first()
        listed = der is not None and (
            x509.load_der_x509_crl(der).get_revoked_certificate_by_serial_number(int(ca.serial, 16))
            is not None
        )
        return ca.revoked_at is not None, listed


def _roles(app: Flask, username: str) -> set[str]:
    with app.app_context():
        found = accounts.find(get_session(), username)
        assert found is not None
        return set(found.role_names)


# The attack, as the audit replayed it -----------------------------------------------------


def test_an_administrator_alone_cannot_make_two_ca_administrators_revoke_a_ca(
    app: Flask, keys: SignerStore
) -> None:
    admin = api_headers(app, "ada", ("admin",))
    client = app.test_client()
    links = []
    for name in ("puppet1", "puppet2"):
        answer = client.post(
            "/api/v1/users", headers=admin, json={"username": name, "roles": ["ca"]}
        )
        assert answer.status_code in (201, 202), answer.get_json()
        links.append(answer.get_json()["setup_link"])
    first, second = (_set_up(app, link) for link in links)
    _revoke_with(app, first, second)
    assert _revoked(app, keys) == (False, False)
    assert "ca" not in _roles(app, "puppet1") | _roles(app, "puppet2")


def test_an_administrator_alone_cannot_make_them_from_the_pages(
    app: Flask, keys: SignerStore
) -> None:
    admin = app.test_client()
    sign_in(app, admin, "ada", ("admin",))
    clients = []
    for name in ("puppet1", "puppet2"):
        page = admin.post("/admin/users/new", data={"username": name, "roles": ["ca"]}).get_data(
            as_text=True
        )
        found = re.search(r"(https?://[^\s<\"]*)?/setup/[A-Za-z0-9_-]+", page)
        assert found, page
        clients.append(_set_up(app, found.group(0)))
    _revoke_with(app, *clients)
    assert _revoked(app, keys) == (False, False)
    assert "ca" not in _roles(app, "puppet1") | _roles(app, "puppet2")


def test_an_administrator_alone_cannot_reset_two_ca_administrators_to_revoke_a_ca(
    app: Flask, keys: SignerStore
) -> None:
    ca_administrator(app, FIRST)
    ca_administrator(app, SECOND)
    admin = api_headers(app, "ada", ("admin",))
    client = app.test_client()
    links = []
    for name in (FIRST, SECOND):
        answer = client.post(f"/api/v1/users/{name}/reset", headers=admin, json={})
        assert answer.status_code in (200, 202), answer.get_json()
        links.append(answer.get_json().get("setup_link"))
    holders = []
    for link in links:
        if link is None:
            continue
        holders.append(_set_up_or_none(app, link))
    if len(holders) == 2 and all(holders):
        _revoke_with(app, *holders)  # type: ignore[arg-type]
    assert _revoked(app, keys) == (False, False)


def _set_up_or_none(app: Flask, link: str) -> FlaskClient | None:
    """Open the account if the link works yet."""
    client = app.test_client()
    if client.get(f"/setup/{_secret(link)}").status_code != 200:
        return None
    return _set_up(app, link)


@pytest.mark.parametrize("way", ["api", "page"])
def test_an_administrator_cannot_give_themselves_roles(app: Flask, way: str) -> None:
    client = app.test_client()
    if way == "api":
        admin = api_headers(app, "ada", ("admin",))
        answer = client.patch(
            "/api/v1/users/ada", headers=admin, json={"roles": ["admin", "ca", "ra"]}
        )
        assert answer.status_code == 409
    else:
        sign_in(app, client, "ada", ("admin",))
        answer = client.post(
            "/admin/users/ada", data={"roles": ["admin", "ca", "ra"], "active": "1"}
        )
        assert answer.status_code == 400
    assert _roles(app, "ada") == {"admin"}


# What stays possible -------------------------------------------------------------------


def _client(app: Flask, username: str, roles: tuple[str, ...]) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, username, roles)
    return client


def _proposal_of(app: Flask, username: str, kind: str) -> int:
    with app.app_context():
        user = accounts.find(get_session(), username)
        assert user is not None
        found = [p.id for p in nominations.open_about(get_session(), user) if p.kind == kind]
        assert len(found) == 1
        return found[0]


def _actions(app: Flask, target: str) -> list[tuple[str, dict[str, Any]]]:
    with app.app_context():
        return [
            (e.action, e.details)
            for e in get_session().scalars(
                select(AuditEntry).where(AuditEntry.target == target).order_by(AuditEntry.seq)
            )
        ]


def test_a_ca_administrator_agrees_and_the_role_is_given(app: Flask) -> None:
    ca_administrator(app, FIRST)
    admin = api_headers(app, "ada", ("admin",))
    answer = app.test_client().post(
        "/api/v1/users", headers=admin, json={"username": "nina", "roles": ["ca", "auditor"]}
    )
    assert answer.status_code == 201
    created = answer.get_json()
    number = created["proposal"]
    assert created["user"]["roles"] == ["auditor"]
    assert created["user"]["awaiting"] == [{"id": number, "kind": "user.ca", "proposed_by": "ada"}]
    first = _client(app, FIRST, ("ca",))
    page = first.get("/ca/proposals").get_data(as_text=True)
    assert "Proposed: making nina a CA administrator" in page
    assert first.post(f"/ca/proposals/{number}/approve").status_code == 303
    assert _roles(app, "nina") == {"auditor", "ca"}
    actions = _actions(app, "user:nina")
    assert [a for a, _d in actions] == [
        "user.create",
        "dual.propose",
        "user.update",
        "dual.approve",
    ]
    assert actions[2][1]["ca_admin"] == "named"
    assert actions[2][1]["proposal"] == number
    # The page of what waits shows who was made a CA administrator lately.
    page = first.get("/ca/proposals").get_data(as_text=True)
    assert "CA administrators named or reset in the last 30 days" in page
    assert re.search(r"<th scope=\"row\"[^>]*>nina</th>\s*<td[^>]*>Named</td>", page)


def test_who_proposed_is_never_the_one_who_agrees(app: Flask) -> None:
    ca_administrator(app, FIRST)
    both = _client(app, "dora", ("admin", "ca"))
    assert (
        both.post("/admin/users/new", data={"username": "nina", "roles": ["ca"]}).status_code == 200
    )
    number = _proposal_of(app, "nina", "user.ca")
    # dora proposed it, so dora does not agree; nina neither, once she has the role.
    assert both.post(f"/ca/proposals/{number}/approve").status_code == 409
    assert "ca" not in _roles(app, "nina")
    assert _client(app, FIRST, ("ca",)).post(f"/ca/proposals/{number}/approve").status_code == 303
    # dora gave nina her role: nina is no second for dora.
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, TARGET)
        assert ca is not None
        dora, nina = accounts.find(session, "dora"), accounts.find(session, "nina")
        assert dora is not None
        assert nina is not None
        proposal = dual.propose_revocation(
            session, ca, user=dora, actor="dora", reason="superseded"
        )
        session.commit()
        with pytest.raises(dual.DualError) as refused:
            dual.approve(session, proposal, user=nina, actor="nina")
        assert refused.value.code == "given-by-proposer"


def test_the_account_itself_does_not_agree(app: Flask) -> None:
    ca_administrator(app, FIRST)
    ca_administrator(app, SECOND)
    admin = api_headers(app, "ada", ("admin",))
    answer = app.test_client().post(f"/api/v1/users/{FIRST}/reset", headers=admin, json={})
    assert answer.status_code == 202
    number = answer.get_json()["proposal"]
    with app.app_context():
        session = get_session()
        proposal = session.get(Proposal, number)
        first = accounts.find(session, FIRST)
        assert proposal is not None
        assert first is not None
        with pytest.raises(dual.DualError) as refused:
            dual.approve(session, proposal, user=first, actor=FIRST)
        assert refused.value.code == "yours"


def test_a_reset_agreed_to_opens_the_link_given_before(app: Flask) -> None:
    ca_administrator(app, FIRST)
    ca_administrator(app, SECOND)
    with app.app_context():
        session = get_session()
        first = accounts.find(session, FIRST)
        assert first is not None
        first.password_hash = "kept until the reset is agreed to"
        session.commit()
    admin = _client(app, "ada", ("admin",))
    page = admin.post(f"/admin/users/{FIRST}/reset", data={"confirm": "1"}).get_data(as_text=True)
    assert "Reset proposed. Nothing is removed yet" in page
    found = re.search(r"/setup/[A-Za-z0-9_-]+", page)
    assert found
    link = found.group(0)
    assert app.test_client().get(link).status_code == 404
    with app.app_context():
        first = accounts.find(get_session(), FIRST)
        assert first is not None
        assert first.password_hash == "kept until the reset is agreed to"
    number = _proposal_of(app, FIRST, "user.reset")
    assert _client(app, SECOND, ("ca",)).post(f"/ca/proposals/{number}/approve").status_code == 303
    assert app.test_client().get(link).status_code == 200
    _set_up(app, link)
    actions = _actions(app, f"user:{FIRST}")
    reset = [d for a, d in actions if a == "user.reset"]
    assert reset[-1]["ca_admin"] == "reset"
    assert reset[-1]["proposal"] == number
    # ada had the link: an account ada holds is no second for ada, nor ada for it.
    with app.app_context():
        session = get_session()
        opened = session.scalars(
            select(AuditEntry).where(
                AuditEntry.target == f"user:{FIRST}", AuditEntry.action == "user.reset"
            )
        ).one()
        assert dual.holder(session, opened) == "ada"


def test_an_account_the_approver_opened_does_not_propose_to_them(app: Flask) -> None:
    ca_administrator(app, FIRST)
    # carlo opened dora's account and holds it: dora proposes, carlo may not approve.
    with app.app_context():
        session = get_session()
        dora, _secret = accounts.create(
            session, actor=SECOND, username="dora", roles=["ca"], agreement="server"
        )
        session.commit()
    ca_administrator(app, SECOND)
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, TARGET)
        dora, second = accounts.find(session, "dora"), accounts.find(session, SECOND)
        assert ca is not None
        assert dora is not None
        assert second is not None
        proposal = dual.propose_revocation(
            session, ca, user=dora, actor="dora", reason="superseded"
        )
        session.commit()
        with pytest.raises(dual.DualError) as refused:
            dual.approve(session, proposal, user=second, actor=SECOND)
        assert refused.value.code == "opened-proposer"


@pytest.mark.parametrize("way", ["api", "page"])
def test_only_who_proposed_withdraws(app: Flask, way: str) -> None:
    proposer = api_headers(app, "ada", ("admin",))
    other = api_headers(app, "abel", ("admin",))
    client = app.test_client()
    assert (
        client.post(
            "/api/v1/users", headers=proposer, json={"username": "nina", "roles": ["ca"]}
        ).status_code
        == 201
    )
    number = _proposal_of(app, "nina", "user.ca")
    if way == "api":
        url = f"/api/v1/users/nina/proposals/{number}"
        assert client.delete(url, headers=other, json={}).status_code == 409
        assert client.delete(url, headers=proposer, json={}).status_code == 204
    else:
        url = f"/admin/users/nina/proposals/{number}/withdraw"
        assert _client(app, "abel", ("admin",)).post(url).status_code == 409
        assert _client(app, "ada", ("admin",)).post(url).status_code == 303
    with app.app_context():
        assert nominations.open_about(get_session(), accounts.find(get_session(), "nina")) == []


def test_a_proposal_ends_with_its_administrator(app: Flask) -> None:
    proposer = api_headers(app, "ada", ("admin",))
    sign_in(app, app.test_client(), "abel", ("admin",))
    client = app.test_client()
    client.post("/api/v1/users", headers=proposer, json={"username": "nina", "roles": ["ca"]})
    number = _proposal_of(app, "nina", "user.ca")
    with app.app_context():
        session = get_session()
        ada, abel = accounts.find(session, "ada"), accounts.find(session, "abel")
        assert ada is not None
        changes = accounts.update(session, ada, actor="abel", acting_user=abel, roles=["auditor"])
        session.commit()
        assert changes["proposals_ended"] == [number]
        proposal = session.get(Proposal, number)
        assert proposal is not None
        assert proposal.status == "ended"


def test_the_server_makes_and_resets_ca_administrators_at_once(app: Flask) -> None:
    runner = app.test_cli_runner()
    made = runner.invoke(args=["user", "create", "nina", "--role", "ca"])
    assert made.exit_code == 0, made.output
    assert _roles(app, "nina") == {"ca"}
    assert runner.invoke(args=["user", "reset", "nina"]).exit_code == 0
    actions = [(a, d.get("ca_admin")) for a, d in _actions(app, "user:nina")]
    assert actions == [("user.create", "named"), ("user.reset", "reset")]


def test_a_ca_administrator_reset_on_the_pages_without_agreement_is_refused(app: Flask) -> None:
    ca_administrator(app, FIRST)
    with app.app_context():
        session = get_session()
        first = accounts.find(session, FIRST)
        assert first is not None
        with pytest.raises(accounts.AccountError) as refused:
            accounts.reset(session, first, actor="ada")
        assert refused.value.code == "ca-agreement"
        with pytest.raises(accounts.AccountError) as refused:
            accounts.create(session, actor="ada", username="nina", roles=["ca"])
        assert refused.value.code == "ca-agreement"


def test_the_ca_administrators_are_told_in_both_languages(app: Flask) -> None:
    ca_administrator(app, FIRST)
    ca_administrator(app, SECOND)
    with app.app_context():
        session = get_session()
        for number, name in enumerate((FIRST, SECOND)):
            user = accounts.find(session, name)
            assert user is not None
            user.email = f"{name}@example.org"
            user.email_verified = chain.now() if number == 0 else None
        session.commit()
    with mail_server() as mailbox:
        use(app, mailbox)
        admin = api_headers(app, "ada", ("admin",))
        app.test_client().post(
            "/api/v1/users", headers=admin, json={"username": "nina", "roles": ["ca"]}
        )
        run_jobs(app)
        # Only to the CA administrators whose address was proved.
        assert [str(m["To"]) for m in mailbox.messages] == [f"{FIRST}@example.org"]
        _to, subject, text = mailbox.last()
        assert subject == (
            "[AINECA] Proposed: CA administrator nina / Proposé : administrateur d'AC nina"
        )
        assert "ada proposes to make the account nina a CA administrator." in text
        assert "ada propose de faire du compte nina un administrateur d'AC." in text
        assert "/ca/proposals" in text
        number = _proposal_of(app, "nina", "user.ca")
        _client(app, SECOND, ("ca",)).post(f"/ca/proposals/{number}/approve")
        run_jobs(app)
        assert len(mailbox.messages) == 2
        _to, subject, text = mailbox.last()
        assert subject.startswith("[AINECA] New CA administrator: nina / ")
        assert f"Proposed by ada, agreed to by {SECOND}." in text
        # Run again, the job sends nothing more.
        with app.app_context():
            entry = (
                get_session()
                .scalars(select(AuditEntry).where(AuditEntry.action == "user.update"))
                .one()
            )
            mail_jobs.ca_admin_notice(entry.seq, entry.hash.hex())
            mail_jobs.ca_admin_notice(entry.seq, "00" * 32)
        assert len(mailbox.messages) == 2
