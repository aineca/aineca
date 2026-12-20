# SPDX-License-Identifier: GPL-3.0-or-later
"""Who changes the address of an account never set up counts as its opener (A2-M1).

The setup link then goes to the address they typed: for a while, their
approval of the owner's requests counts as the owner's own (ADR 0037).
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from flask import Flask
from flask.testing import FlaskClient

from aineca import openings, registration, signup
from aineca.audit import chain
from aineca.auth import accounts
from aineca.db import get_session
from aineca.signer import service
from tests.conftest import api_headers, sign_in
from tests.registration import (
    SignerStore,
    add_profile,
    approve,
    attach_everywhere,
    file_request,
    install,
    make_csr,
    signer_store,
)
from tests.smtp import Mailbox, mail_server, run_jobs, use

pytestmark = pytest.mark.services
CSR = make_csr("www.example.org", ["www.example.org"])
TAKEN = "oscar-box@example.net"


@pytest.fixture
def mailbox() -> Iterator[Mailbox]:
    with mail_server() as found:
        yield found


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SignerStore]:
    with signer_store(tmp_path_factory.mktemp("signer") / "store") as made:
        yield made


@pytest.fixture
def app(db_app: Flask, keys: SignerStore, mailbox: Mailbox) -> Iterator[Flask]:
    db_app.config["WTF_CSRF_ENABLED"] = False  # the pages' own tests check it
    use(db_app, mailbox)
    install(db_app, keys)
    add_profile(db_app)
    for name in ("rita", "oscar"):
        sign_in(db_app, db_app.test_client(), name, ("ra",))
        attach_everywhere(db_app, name)
    with db_app.app_context():
        signup.allow_setup_by_mail(get_session(), actor="tests", value=True)
        get_session().commit()
    yield db_app
    service.detach()


def _client(app: Flask, username: str) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, username, ("ra",))
    return client


def _created_by_rita(app: Flask, mailbox: Mailbox) -> None:
    page = _client(app, "rita").post(
        "/ra/subscribers/new",
        data={
            "username": "nina",
            "email": "nina@example.org",
            "profiles": "web",
            "send_link": "1",
        },
    )
    assert page.status_code == 200
    run_jobs(app)
    assert mailbox.last()[0] == "nina@example.org"


def _taken_by_link(app: Flask, mailbox: Mailbox) -> None:
    """Whoever reads the new address asks for a link and sets the account up."""
    anonymous = app.test_client()
    assert anonymous.post("/setup-link/", data={"email": TAKEN}).status_code == 303
    run_jobs(app)
    assert mailbox.last()[0] == TAKEN
    assert anonymous.get(mailbox.link()).status_code == 200


@pytest.mark.parametrize("way", ["page", "api"])
def test_who_changes_the_address_does_not_approve_alone(
    app: Flask, mailbox: Mailbox, way: str
) -> None:
    _created_by_rita(app, mailbox)
    if way == "page":
        answer = _client(app, "oscar").post(
            "/ra/subscribers/nina", data={"display_name": "", "email": TAKEN, "active": "1"}
        )
        assert answer.status_code == 303
    else:
        answer = app.test_client().patch(
            "/api/v1/subscribers/nina",
            headers=api_headers(app, "oscar", ("ra",)),
            json={"email": TAKEN},
        )
        assert answer.status_code == 200
    _taken_by_link(app, mailbox)
    number = file_request(app, "nina", CSR)
    for officer in ("rita", "oscar"):
        with pytest.raises(registration.RegistrationError) as refused:
            approve(app, number, officer)
        assert refused.value.code == "opened-account"
    with app.app_context():
        session = get_session()
        nina, oscar = accounts.find(session, "nina"), accounts.find(session, "oscar")
        assert nina is not None
        assert oscar is not None
        # The signer asks the same table.
        assert oscar.id in openings.openers(session, nina.id, chain.now())


def test_the_address_of_an_account_set_up_opens_nothing(app: Flask) -> None:
    sign_in(app, app.test_client(), "nina", ("subscriber",))
    with app.app_context():
        session = get_session()
        nina = accounts.find(session, "nina")
        assert nina is not None
        nina.password_hash = "set up already"
        session.commit()
    _client(app, "oscar").post(
        "/ra/subscribers/nina", data={"display_name": "", "email": TAKEN, "active": "1"}
    )
    with app.app_context():
        session = get_session()
        nina = accounts.find(session, "nina")
        assert nina is not None
        assert openings.openers(session, nina.id, chain.now()) == set()
