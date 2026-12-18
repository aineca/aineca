# SPDX-License-Identifier: GPL-3.0-or-later
"""The rows the code locks are held, as another connection sees them.

Each test stops where the code holds a row, and tries to take it from a
second connection without waiting: it must be refused.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any, Final

import pytest
from flask import Flask
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from aineca import registration
from aineca.auth import accounts
from aineca.db import get_engine, get_session
from aineca.models.ra import CertificateRequest
from aineca.signer import jobs, service
from tests.conftest import sign_in
from tests.registration import (
    SignerStore,
    add_profile,
    allow,
    attach_everywhere,
    file_request,
    install,
    make_csr,
    run_signer,
    signer_store,
)

pytestmark = pytest.mark.services
CSR = make_csr("www.example.org", ["www.example.org"])
_LOCK_NOT_AVAILABLE: Final = "55P03"
_TAKE: Final = {
    "request": text("SELECT 1 FROM certificate_requests WHERE id = :id FOR UPDATE NOWAIT"),
    # Not FOR UPDATE: a row that refers to the profile takes FOR KEY SHARE on it.
    "profile": text("SELECT 1 FROM profiles WHERE id = :id FOR NO KEY UPDATE NOWAIT"),
    "head": text("SELECT 1 FROM audit_head WHERE id = 1 FOR UPDATE NOWAIT"),
}


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SignerStore]:
    with signer_store(tmp_path_factory.mktemp("signer") / "store") as made:
        yield made


@pytest.fixture
def app(db_app: Flask, keys: SignerStore) -> Iterator[Flask]:
    install(db_app, keys)
    add_profile(db_app)
    sign_in(db_app, db_app.test_client(), "sam", ("subscriber",))
    sign_in(db_app, db_app.test_client(), "rita", ("ra",))
    attach_everywhere(db_app, "rita")
    allow(db_app, "sam", ["web"])
    yield db_app
    service.detach()


def _held(app: Flask, what: str, row: int = 1) -> bool:
    """Whether another connection is refused the row at once."""
    with app.app_context():
        engine = get_engine()
    with engine.connect() as other:
        try:
            other.execute(_TAKE[what], {"id": row})
        except OperationalError as error:
            if getattr(error.orig, "sqlstate", None) != _LOCK_NOT_AVAILABLE:
                raise
            return True
        finally:
            other.rollback()
    return False


def test_an_approval_holds_its_request_and_profile(
    app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    number = file_request(app, "sam", CSR)
    seen: list[bool] = []
    require = registration._require_decider

    def watched(*args: Any, **kwargs: Any) -> None:
        # Before the approval changes anything: the lock alone holds the row.
        seen.append(_held(app, "request", number))
        require(*args, **kwargs)

    monkeypatch.setattr(registration, "_require_decider", watched)
    with app.app_context():
        session = get_session()
        request = session.get(CertificateRequest, number)
        officer = accounts.find(session, "rita")
        assert request is not None
        assert officer is not None
        profile = request.profile_id
        assert not _held(app, "request", number)
        registration.approve(session, request, officer, actor="rita", version=1)
        # Until the commit, nobody changes the request or its profile meanwhile.
        assert seen == [True]
        assert _held(app, "profile", profile)
        session.rollback()
    assert not _held(app, "request", number)


def test_the_signer_holds_the_request_it_issues(
    app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    number = file_request(app, "sam", CSR)
    with app.app_context():
        session = get_session()
        request = session.get(CertificateRequest, number)
        officer = accounts.find(session, "rita")
        assert request is not None
        assert officer is not None
        registration.approve(session, request, officer, actor="rita", version=1)
        session.commit()
        assert registration.send(session, request)
    seen: list[bool] = []
    issue = jobs._issue

    def watched(*args: Any, **kwargs: Any) -> Any:
        seen.append(_held(app, "request", number))
        return issue(*args, **kwargs)

    monkeypatch.setattr(jobs, "_issue", watched)
    run_signer(app)
    # Held while the signer checks and issues: a second job for it waits.
    assert seen == [True]


def test_the_head_of_the_audit_chain_is_held_once_taken(app: Flask) -> None:
    with app.app_context():
        session = get_session()
        assert not _held(app, "head")
        session.execute(text("SELECT seq, hash FROM aineca_audit_lock_head()"))
        assert _held(app, "head")
        session.rollback()
