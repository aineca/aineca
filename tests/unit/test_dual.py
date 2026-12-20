# SPDX-License-Identifier: GPL-3.0-or-later
"""Two CA administrators revoke a CA, or open or widen an exception (ADR 0040)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select, text

from aineca import audit, authorities, dual, revocation
from aineca.auth import accounts
from aineca.db import get_engine, get_session
from aineca.models.audit import AuditEntry
from aineca.models.auth import User
from aineca.models.ra import CertificateRequest, Proposal
from aineca.models.status import CRL
from aineca.profiles import store
from aineca.signer import service
from tests.conftest import api_headers, done_code, sign_in
from tests.dual import FIRST, SECOND, allow_exception, ca_administrator
from tests.registration import (
    SignerStore,
    add_profile,
    allow,
    approve,
    attach_everywhere,
    file_request,
    install,
    make_csr,
    publish,
    run_signer,
    signer_store,
)

pytestmark = pytest.mark.services
OLD_KEY = make_csr(
    "old.example.org", ["old.example.org"], key=ec.generate_private_key(ec.SECP256R1())
)
LEGACY = {"legacy_key_types": ["ec-p256"], "legacy_reason": "Old servers, until 2028"}


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SignerStore]:
    with signer_store(tmp_path_factory.mktemp("signer") / "store") as made:
        yield made


@pytest.fixture
def app(db_app: Flask, keys: SignerStore) -> Iterator[Flask]:
    db_app.config["WTF_CSRF_ENABLED"] = False  # the pages' own tests check it
    install(db_app, keys)
    ca_administrator(db_app, FIRST)
    ca_administrator(db_app, SECOND)
    sign_in(db_app, db_app.test_client(), "sam", ("subscriber",))
    sign_in(db_app, db_app.test_client(), "rita", ("ra",))
    attach_everywhere(db_app, "rita")
    yield db_app
    service.detach()


def _client(app: Flask, username: str) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, username, ("ca",))
    return client


def _sql(app: Flask, statement: str) -> None:
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text(statement))


def _user(username: str) -> User:
    found = accounts.find(get_session(), username)
    assert found is not None
    return found


def _status(app: Flask, number: int) -> tuple[str, str | None]:
    with app.app_context():
        request = get_session().get(CertificateRequest, number)
        assert request is not None
        return request.status, request.failure


def _crl_lists(app: Flask, ca: str, revoked: str) -> bool:
    with app.app_context():
        session = get_session()
        issuer, child = authorities.find(session, ca), authorities.find(session, revoked)
        assert issuer is not None
        assert child is not None
        der = session.scalars(
            select(CRL.crl).where(CRL.authority_id == issuer.id).order_by(CRL.number.desc())
        ).first()
        if der is None:
            return False
        found = x509.load_der_x509_crl(der)
        return found.get_revoked_certificate_by_serial_number(int(child.serial, 16)) is not None


def _actions(app: Flask, prefix: str) -> list[tuple[str, str, dict[str, Any]]]:
    with app.app_context():
        return [
            (e.action, e.actor, e.details)
            for e in get_session().scalars(
                select(AuditEntry)
                .where(AuditEntry.action.startswith(prefix))
                .order_by(AuditEntry.seq)
            )
        ]


# Revoking a CA ------------------------------------------------------------------------


def _propose_revocation(app: Flask, by: str = FIRST) -> int:
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        proposal = dual.propose_revocation(
            session, ca, user=_user(by), actor=by, reason="ca_compromise"
        )
        session.commit()
        return proposal.id


def _approve(app: Flask, number: int, by: str) -> str:
    with app.app_context():
        session = get_session()
        proposal = session.get(Proposal, number)
        assert proposal is not None
        try:
            dual.approve(session, proposal, user=_user(by), actor=by)
        except dual.DualError as exc:
            session.rollback()
            return exc.code
        session.commit()
        return "done"


def test_a_ca_is_revoked_only_once_a_second_administrator_approves(
    app: Flask, keys: SignerStore
) -> None:
    number = _propose_revocation(app)
    with app.app_context():
        ca = authorities.find(get_session(), "issuing-classical")
        assert ca is not None
        assert ca.revoked_at is None
    assert _approve(app, number, FIRST) == "own"
    assert _approve(app, number, SECOND) == "done"
    assert _approve(app, number, SECOND) == "closed"
    publish(app, keys.store)  # type: ignore[arg-type]
    assert _crl_lists(app, "root-classical", "issuing-classical")
    (proposed, approved) = _actions(app, "dual.")
    assert (proposed[0], proposed[1], approved[0], approved[1]) == (
        "dual.propose",
        FIRST,
        "dual.approve",
        SECOND,
    )
    assert approved[2]["proposed_by"] != approved[2]["approved_by"]
    (revoked,) = _actions(app, "ca.revoke")
    assert revoked[1] == SECOND
    assert revoked[2]["proposal"] == number


def test_the_second_is_really_a_second_person(app: Flask) -> None:
    number = _propose_revocation(app)
    # A CA administrator since after the proposal.
    ca_administrator(app, "late")
    assert _approve(app, number, "late") == "too-new"
    # One the proposer made a CA administrator.
    with app.app_context():
        session = get_session()
        accounts.create(session, actor=FIRST, username="friend", roles=["ca"], agreement="server")
        session.commit()
    with app.app_context():
        session = get_session()
        proposal = session.get(Proposal, number)
        assert proposal is not None
        dual.withdraw(session, proposal, user=_user(FIRST), actor=FIRST)
        session.commit()
    again = _propose_revocation(app)
    assert _approve(app, again, "friend") == "given-by-proposer"
    # An account whose role the audit chain does not show at all.
    sign_in(app, app.test_client(), "nobody", ("ca",))
    assert _approve(app, again, "nobody") == "too-new"


def test_only_the_proposer_withdraws(app: Flask) -> None:
    number = _propose_revocation(app)
    for by, code in ((SECOND, "not-own"), (FIRST, "done")):
        with app.app_context():
            session = get_session()
            proposal = session.get(Proposal, number)
            assert proposal is not None
            try:
                dual.withdraw(session, proposal, user=_user(by), actor=by)
                session.commit()
                found = "done"
            except dual.DualError as exc:
                session.rollback()
                found = exc.code
        assert found == code
    assert _approve(app, number, SECOND) == "closed"


def test_the_signer_lists_no_ca_revoked_by_one_person(app: Flask, keys: SignerStore) -> None:
    """A revocation written without the second approval is not published."""
    _sql(
        app,
        "UPDATE certificate_authorities SET revoked_at = now(), "
        "revocation_reason = 'superseded' WHERE name = 'issuing-classical'",
    )
    publish(app, keys.store)  # type: ignore[arg-type]
    assert not _crl_lists(app, "root-classical", "issuing-classical")
    failed = [d for a, _actor, d in _actions(app, "crl.sign") if "approved" in d.get("reason", "")]
    assert failed
    assert (
        "no second CA administrator approved revoking CA issuing-classical" in (failed[0]["reason"])
    )


def test_the_signer_checks_both_entries(app: Flask, keys: SignerStore) -> None:
    """Entries appended by one person, naming that person twice, do not count."""
    _sql(
        app,
        "UPDATE certificate_authorities SET revoked_at = now(), "
        "revocation_reason = 'superseded' WHERE name = 'issuing-classical'",
    )
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        me = _user(FIRST).id
        shared = {"proposal": 99, "kind": dual.REVOKE_CA, "proposed_by": me}
        target = authorities.target(ca)
        audit.record(session, actor=FIRST, action=dual.PROPOSE, target=target, details=shared)
        audit.record(
            session,
            actor=FIRST,
            action=dual.APPROVE,
            target=target,
            details={**shared, "approved_by": me, "authority": ca.id},
        )
        session.commit()
    publish(app, keys.store)  # type: ignore[arg-type]
    assert not _crl_lists(app, "root-classical", "issuing-classical")
    reasons = [d.get("reason", "") for _a, _actor, d in _actions(app, "crl.sign")]
    assert any("the same account proposed and approved" in r for r in reasons)


def test_revocation_pages(app: Flask) -> None:
    first, second = _client(app, FIRST), _client(app, SECOND)
    path = "/ca/authorities/issuing-classical"
    data = {"reason": "superseded", "confirm": "issuing-classical"}
    assert first.post(f"{path}/revoke", data=data).status_code == 303
    listed = second.get("/ca/proposals").get_data(as_text=True)
    assert "Revocation of issuing-classical proposed" in listed
    assert "Approve: revoke issuing-classical" in listed
    assert "Withdraw my proposal" in first.get("/ca/proposals").get_data(as_text=True)
    assert second.post("/ca/proposals/1/withdraw").status_code == 409
    approved = second.post("/ca/proposals/1/approve", data={"confirm": "issuing-classical"})
    assert approved.headers["Location"].endswith("issuing-classical")
    assert done_code(second) == "approved"
    assert "This CA is revoked" in second.get(path).get_data(as_text=True)
    assert "Nothing waits." in second.get("/ca/proposals").get_data(as_text=True)


# An exception to the floor --------------------------------------------------------------


def _old_profile(app: Flask) -> None:
    add_profile(app, "old", **LEGACY)
    allow(app, "sam", ["old"])


def test_a_profile_with_an_exception_waits_to_be_enabled(app: Flask) -> None:
    _old_profile(app)
    with app.app_context():
        profile = store.find(get_session(), "old")
        assert profile is not None
        assert not profile.active
    first = _client(app, FIRST)
    proposed = first.post("/ca/profiles/old/state", data={"active": "1"})
    assert proposed.headers["Location"].endswith("old")
    assert done_code(first) == "proposed"
    with app.app_context():
        profile = store.find(get_session(), "old")
        assert profile is not None
        assert not profile.active
    second = _client(app, SECOND)
    assert "Approve the exception" in second.get("/ca/profiles/old").get_data(as_text=True)
    assert second.post("/ca/proposals/1/approve").status_code == 303
    with app.app_context():
        profile = store.find(get_session(), "old")
        assert profile is not None
        assert profile.active


def test_certificates_below_the_floor_need_the_second_approval(app: Flask) -> None:
    _old_profile(app)
    # Enabled by one person only, as by a change written straight to the database.
    _sql(app, "UPDATE profiles SET active = true WHERE name = 'old'")
    number = file_request(app, "sam", OLD_KEY, profile="old")
    approve(app, number, "rita")
    run_signer(app)
    status, failure = _status(app, number)
    assert status == "failed"
    assert "no second CA administrator approved the exception of profile old" in (failure or "")
    _sql(app, "UPDATE profiles SET active = false WHERE name = 'old'")
    allow_exception(app, "old")
    number = file_request(app, "sam", OLD_KEY, profile="old")
    approve(app, number, "rita")
    run_signer(app)
    assert _status(app, number)[0] == "issued"


def test_enabled_again_it_needs_a_second_approval_again(app: Flask) -> None:
    _old_profile(app)
    allow_exception(app, "old")
    _sql(app, "UPDATE profiles SET active = false WHERE name = 'old'")
    with app.app_context():
        session = get_session()
        profile = store.find(session, "old")
        assert profile is not None
        with pytest.raises(store.NeedsSecondError):
            store.set_active(session, profile, actor=FIRST, active=True)
        session.rollback()
    # Enabled by one person, past the pages: the signer sees it in the chain.
    with app.app_context():
        session = get_session()
        profile = store.find(session, "old")
        assert profile is not None
        store.set_active(session, profile, actor=FIRST, active=True, approved=True)
        session.commit()
    number = file_request(app, "sam", OLD_KEY, profile="old")
    approve(app, number, "rita")
    run_signer(app)
    status, failure = _status(app, number)
    assert status == "failed"
    assert "enabled again" in (failure or "")


def _content(app: Flask, **changes: Any) -> tuple[int, dict[str, Any]]:
    with app.app_context():
        profile = store.find(get_session(), "old")
        assert profile is not None
        return profile.version, {**profile.current.content, **changes}


def test_narrowing_needs_one_person_and_widening_two(app: Flask) -> None:
    _old_profile(app)
    allow_exception(app, "old")
    first = _client(app, FIRST)
    base, wider = _content(app, legacy_key_types=["ec-p256", "rsa-2048"])
    proposed = first.post("/ca/profiles/old/edit", data=_form(wider, base))
    assert proposed.headers["Location"].endswith("old")
    assert done_code(first) == "proposed"
    assert _content(app)[0] == base  # no version yet
    # Another change to the profile meanwhile ends the proposal.
    base, longer = _content(app, max_days=200)
    assert first.post("/ca/profiles/old/edit", data=_form(longer, base)).status_code == 303
    with app.app_context():
        found = get_session().scalars(select(Proposal).order_by(Proposal.id)).all()
        assert [p.status for p in found] == ["done", "ended"]
    # Narrowed by one person, it still issues.
    number = file_request(app, "sam", OLD_KEY, profile="old")
    approve(app, number, "rita")
    run_signer(app)
    assert _status(app, number)[0] == "issued"
    # A wider version written past the pages is refused by the signer.
    base, wider = _content(app, legacy_key_types=["ec-p256", "rsa-2048"])
    with app.app_context():
        session = get_session()
        profile = store.find(session, "old")
        assert profile is not None
        store.update(session, profile, actor=FIRST, base=base, content=wider, approved=True)
        session.commit()
    number = file_request(app, "sam", OLD_KEY, profile="old")
    approve(app, number, "rita")
    run_signer(app)
    assert _status(app, number)[0] == "failed"


def _form(content: dict[str, Any], base: int) -> dict[str, Any]:
    """The profile form, as the browser posts it, from a content."""
    form: dict[str, Any] = {
        "base": str(base),
        "title": content["title"],
        "description": content.get("description", ""),
        "max_days": str(content["max_days"]),
        "default_days": str(content["default_days"]),
        "domains": " ".join(content.get("domains") or ()),
        "networks": "\n".join(content.get("networks") or ()),
        "legacy_reason": content.get("legacy_reason", ""),
    }
    for many in ("key_types", "legacy_key_types", "key_usage", "extended_key_usage"):
        form[many] = list(content.get(many) or ())
    if content.get("wildcards"):
        form["wildcards"] = "1"
    for hierarchy, name in content["authorities"].items():
        form[f"authority-{hierarchy}"] = name or ""
    for attribute, rule in (content.get("subject") or {}).items():
        form[f"subject-{attribute}-rule"] = rule["rule"]
        form[f"subject-{attribute}-value"] = rule.get("value", "")
    for kind, rule in (content.get("san") or {}).items():
        form[f"san-{kind}"] = rule
    return form


def test_api(app: Flask) -> None:
    _old_profile(app)
    headers = api_headers(app, FIRST, ("ca",))
    client = app.test_client()
    enabling = client.patch("/api/v1/profiles/old", json={"active": True}, headers=headers)
    assert enabling.status_code == 202
    proposal = enabling.get_json()
    assert (proposal["kind"], proposal["profile"], proposal["key_types"]) == (
        "profile.exception",
        "old",
        ["ec-p256"],
    )
    listed = client.get("/api/v1/proposals", headers=headers).get_json()
    assert [p["id"] for p in listed] == [proposal["id"]]
    item = f"/api/v1/proposals/{proposal['id']}"
    second = api_headers(app, SECOND, ("ca",))
    as_json = {"content_type": "application/json"}
    assert client.delete(item, headers=second, **as_json).status_code == 409
    assert client.delete(item, headers=headers, **as_json).status_code == 204
    assert client.get(item, headers=headers).get_json()["status"] == "withdrawn"
    again = client.patch("/api/v1/profiles/old", json={"active": True}, headers=headers)
    approval = f"/api/v1/proposals/{again.get_json()['id']}/approval"
    done = client.post(approval, json={}, headers=second)
    assert (done.status_code, done.get_json()["status"]) == (200, "done")
    base, wider = _content(app, legacy_key_types=["ec-p256", "rsa-2048"])
    put = client.put(
        "/api/v1/profiles/old", json={"base_version": base, "content": wider}, headers=headers
    )
    assert (put.status_code, put.get_json()["key_types"]) == (202, ["ec-p256", "rsa-2048"])


# What the review of the first version found ----------------------------------------------


def test_a_ca_with_the_same_key_is_listed_with_it(app: Flask, keys: SignerStore) -> None:
    """Revoked with it for a compromised key, a CA of the same key blocks no CRL."""
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text(
                "INSERT INTO certificate_authorities (name, parent_id, certificate, fingerprint,"
                " public_key_sha256, subject, serial, algorithm, path_length, not_before,"
                " not_after) SELECT 'twin', parent_id, certificate, :fingerprint,"
                " public_key_sha256, subject, serial, algorithm, path_length, not_before,"
                " not_after FROM certificate_authorities WHERE name = 'issuing-classical'"
            ),
            {"fingerprint": b"\x01" * 32},
        )
    assert _approve(app, _propose_revocation(app), SECOND) == "done"
    (approved,) = [d for a, _actor, d in _actions(app, dual.APPROVE)]
    with app.app_context():
        twin = authorities.find(get_session(), "twin")
        assert twin is not None
        assert twin.revoked_at is not None
        assert approved["same_key"] == [twin.id]
    publish(app, keys.store)  # type: ignore[arg-type]
    assert _crl_lists(app, "root-classical", "issuing-classical")


def test_rows_the_signer_cannot_trust_list_no_ca(app: Flask, keys: SignerStore) -> None:
    """A CA's serial number listed through another row still needs its two approvals."""
    _sql(
        app,
        "UPDATE certificate_authorities SET revoked_at = now(), revocation_reason = 'superseded'"
        " WHERE name = 'root-ml-dsa'",
    )
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text(
                "INSERT INTO earlier_ca_certificates (authority_id, issuer_id, certificate,"
                " fingerprint, serial, not_after) SELECT"
                " (SELECT id FROM certificate_authorities WHERE name = 'root-ml-dsa'),"
                " (SELECT id FROM certificate_authorities WHERE name = 'root-classical'),"
                " certificate, :fingerprint, serial, not_after"
                " FROM certificate_authorities WHERE name = 'issuing-classical'"
            ),
            {"fingerprint": b"\x02" * 32},
        )
    publish(app, keys.store)  # type: ignore[arg-type]
    assert not _crl_lists(app, "root-classical", "issuing-classical")


def test_a_last_crl_counts_only_signed_by_the_ca(app: Flask) -> None:
    from datetime import UTC, datetime, timedelta

    from cryptography.hazmat.primitives import hashes, serialization

    from aineca.signer.publication import _listed_before

    with app.app_context():
        ca = authorities.find(get_session(), "root-classical")
        assert ca is not None
        subject = x509.load_der_x509_certificate(ca.certificate).subject
        moment = datetime.now(UTC)
        forged = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(subject)
            .last_update(moment)
            .next_update(moment + timedelta(days=1))
            .add_revoked_certificate(
                x509.RevokedCertificateBuilder().serial_number(7).revocation_date(moment).build()
            )
            .sign(ec.generate_private_key(ec.SECP384R1()), hashes.SHA384())
        )
        der = forged.public_bytes(serialization.Encoding.DER)
        assert _listed_before(ca, CRL(crl=der, entries=1)) == set()


def test_an_exception_saved_by_an_earlier_release_is_approved(app: Flask) -> None:
    add_profile(app, "old", **LEGACY)
    _sql(
        app,
        "INSERT INTO profile_versions (profile_id, number, content, author) SELECT profile_id, 2,"
        " content || '{\"self_approval\": false}'::jsonb, 'old-release' FROM profile_versions"
        " WHERE number = 1 AND profile_id = (SELECT id FROM profiles WHERE name = 'old')",
    )
    _sql(app, "UPDATE profiles SET version = 2 WHERE name = 'old'")
    allow_exception(app, "old")
    with app.app_context():
        profile = store.find(get_session(), "old")
        assert profile is not None
        assert (profile.active, profile.version) == (True, 2)


def _keep(app: Flask) -> int:
    """Propose to keep the exception of the enabled profile ``old`` as it is."""
    with app.app_context():
        session = get_session()
        profile = store.find(session, "old")
        assert profile is not None
        proposal = dual.propose_exception(
            session,
            profile,
            user=_user(FIRST),
            actor=FIRST,
            base=profile.version,
            content=dict(profile.current.content),
        )
        session.commit()
        return proposal.id


def test_disabling_the_profile_ends_its_proposal(app: Flask) -> None:
    _old_profile(app)
    allow_exception(app, "old")
    number = _keep(app)
    with app.app_context():
        session = get_session()
        profile = store.find(session, "old")
        assert profile is not None
        store.set_active(session, profile, actor="third", active=False)
        session.commit()
    assert _approve(app, number, SECOND) == "closed"
    with app.app_context():
        profile = store.find(get_session(), "old")
        assert profile is not None
        assert not profile.active


def test_an_account_the_proposer_held_does_not_approve(app: Flask) -> None:
    ca_administrator(app, "third")
    with app.app_context():
        session = get_session()
        # Reset by the proposer, before the proposal: they had its link.
        accounts.reset(session, _user(SECOND), actor=FIRST, agreement="server")
        # Opened by the proposer, the role given later by someone else.
        accounts.create(session, actor=FIRST, username="opened", roles=["ra"])
        session.commit()
        accounts.update(
            session,
            _user("opened"),
            actor="admin",
            acting_user=None,
            roles=["ca"],
            agreement="server",
        )
        session.commit()
    number = _propose_revocation(app)
    assert _approve(app, number, SECOND) == "opened"
    assert _approve(app, number, "opened") == "opened"
    with app.app_context():
        session = get_session()
        # Reset by someone else, after the proposal.
        accounts.reset(session, _user("third"), actor="admin", agreement="server")
        session.commit()
    assert _approve(app, number, "third") == "opened"
    with app.app_context():
        session = get_session()
        proposal = session.get(Proposal, number)
        assert proposal is not None
        dual.withdraw(session, proposal, user=_user(FIRST), actor=FIRST)
        # Reset again by someone else, before the next proposal: it approves.
        accounts.reset(session, _user(SECOND), actor="admin", agreement="server")
        session.commit()
    assert _approve(app, _propose_revocation(app), SECOND) == "done"


def test_a_ca_its_last_crl_lists_stays_listed(app: Flask, keys: SignerStore) -> None:
    """Revoked before two administrators were needed, it stays in the CRL."""
    from datetime import UTC, datetime, timedelta

    from cryptography.hazmat.primitives import serialization

    from aineca import revocation
    from aineca.signer import status

    with app.app_context():
        session = get_session()
        root = authorities.find(session, "root-classical")
        child = authorities.find(session, "issuing-classical")
        assert root is not None
        assert child is not None
        moment = datetime.now(UTC).replace(microsecond=0) - timedelta(days=2)
        key = next(k for k in keys.store.list_keys() if k.label == "root classical")
        listed = [revocation.Entry(int(child.serial, 16), moment, "superseded")]
        made = status.make_crl(
            keys.store,
            key,
            x509.load_der_x509_certificate(root.certificate),
            listed,
            number=1,
            this_update=moment,
            next_update=moment + timedelta(days=1),
        )
        der = made.public_bytes(serialization.Encoding.DER)
        session.add(
            CRL(
                authority_id=root.id,
                number=1,
                this_update=moment,
                next_update=moment + timedelta(days=1),
                entries=1,
                entries_sha256=revocation.digest(listed),
                imported=False,
                crl=der,
                fingerprint=_sha256(der),
            )
        )
        session.commit()
    _sql(
        app,
        "UPDATE certificate_authorities SET revoked_at = now() - interval '2 days',"
        " revocation_reason = 'superseded' WHERE name = 'issuing-classical'",
    )
    publish(app, keys.store)  # type: ignore[arg-type]
    with app.app_context():
        root = authorities.find(get_session(), "root-classical")
        assert root is not None
        numbers = get_session().scalars(select(CRL.number).where(CRL.authority_id == root.id))
        assert max(numbers) == 2
    assert _crl_lists(app, "root-classical", "issuing-classical")


def _sha256(data: bytes) -> bytes:
    import hashlib

    return hashlib.sha256(data).digest()


def test_a_role_given_by_a_change_counts(app: Flask) -> None:
    with app.app_context():
        session = get_session()
        accounts.create(session, actor="admin", username="changed", roles=["ra"])
        session.commit()
        accounts.update(
            session,
            _user("changed"),
            actor="admin",
            acting_user=None,
            roles=["ca"],
            agreement="server",
        )
        session.commit()
    assert _approve(app, _propose_revocation(app), "changed") == "done"


@pytest.mark.parametrize(
    "change", [{"active": False}, {"roles": ["ra"]}, "reset"], ids=["off", "role", "reset"]
)
def test_proposals_end_with_their_author(app: Flask, change: dict[str, Any] | str) -> None:
    number = _propose_revocation(app)
    with app.app_context():
        session = get_session()
        if change == "reset":
            accounts.reset(session, _user(FIRST), actor="admin", agreement="server")
        else:
            assert isinstance(change, dict)
            accounts.update(session, _user(FIRST), actor="admin", acting_user=None, **change)
        session.commit()
        proposal = session.get(Proposal, number)
        assert proposal is not None
        assert proposal.status == "ended"
    assert _approve(app, number, SECOND) == "closed"
    assert [a for a, _actor, _d in _actions(app, "dual.")] == [dual.PROPOSE, dual.END]


def test_the_second_sees_what_changes(app: Flask) -> None:
    _old_profile(app)
    allow_exception(app, "old")
    base, wider = _content(app, legacy_key_types=["ec-p256", "rsa-2048"])
    first, second = _client(app, FIRST), _client(app, SECOND)
    assert first.post("/ca/profiles/old/edit", data=_form(wider, base)).status_code == 303
    page = second.get("/ca/profiles/old").get_data(as_text=True)
    assert f"What changes from version {base}" in page
    assert "<code>legacy_key_types</code>" in page
    assert "[&#34;ec-p256&#34;, &#34;rsa-2048&#34;]" in page


def test_the_exception_in_force_is_proposed_on_the_api(app: Flask) -> None:
    _old_profile(app)
    headers = api_headers(app, FIRST, ("ca",))
    client = app.test_client()
    made = client.post("/api/v1/profiles/old/exception", json={}, headers=headers)
    assert (made.status_code, made.get_json()["reason"]) == (202, "enable")
    again = client.post("/api/v1/profiles/old/exception", json={}, headers=headers)
    assert again.status_code == 409


def test_enabling_with_a_wider_content_does_both(app: Flask) -> None:
    _old_profile(app)
    base, wider = _content(app, legacy_key_types=["ec-p256", "rsa-2048"])
    with app.app_context():
        session = get_session()
        profile = store.find(session, "old")
        assert profile is not None
        proposal = dual.propose_exception(
            session, profile, user=_user(FIRST), actor=FIRST, base=base, content=wider, why="enable"
        )
        session.commit()
        number = proposal.id
    assert _approve(app, number, SECOND) == "done"
    with app.app_context():
        profile = store.find(get_session(), "old")
        assert profile is not None
        assert (profile.active, profile.version) == (True, base + 1)


# Another issuer, and the CRL of a ceremony ---------------------------------------------


def _elsewhere(app: Flask, keep: dict[str, Any] | None = None) -> tuple[bytes, bytes, int]:
    """Import an offline root, and a certificate it gives issuing-classical's key.

    Args:
        app: The application.
        keep: Given, receives the root's key and certificate.

    Returns:
        The new certificate, the root's CRL revoking it for a compromised
        key, and the serial number of the certificate root-classical gave.
    """
    import datetime

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    pem = serialization.Encoding.PEM
    moment = datetime.datetime.now(datetime.UTC)
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Offline root")])
    if keep is not None:
        keep["key"] = key
    identifier = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    root = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(moment - datetime.timedelta(days=1))
        .not_valid_after(moment + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(identifier, critical=False)
        .sign(key, hashes.SHA384())
    )
    if keep is not None:
        keep["root"] = root
    with app.app_context():
        session = get_session()
        authorities.import_certificate(
            session,
            actor=FIRST,
            name="offline",
            data=root.public_bytes(pem),
            expected_sha256=root.fingerprint(hashes.SHA256()).hex(),
        )
        session.commit()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        real = x509.load_der_x509_certificate(ca.certificate)
        builder = (
            x509.CertificateBuilder()
            .subject_name(real.subject)
            .issuer_name(name)
            .public_key(real.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(real.not_valid_before_utc + datetime.timedelta(seconds=1))
            .not_valid_after(moment + datetime.timedelta(days=365))
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(identifier),
                critical=False,
            )
        )
        for extension in real.extensions:
            if extension.oid != x509.AuthorityKeyIdentifier.oid:
                builder = builder.add_extension(extension.value, critical=extension.critical)
        moved = builder.sign(key, hashes.SHA384())
        crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(name)
            .last_update(moment)
            .next_update(moment + datetime.timedelta(days=7))
            .add_extension(x509.CRLNumber(1), critical=False)
            .add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(moved.serial_number)
                .revocation_date(moment)
                .add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), critical=False)
                .build()
            )
            .sign(key, hashes.SHA384())
        )
        return moved.public_bytes(pem), crl.public_bytes(pem), real.serial_number


def _sha(pem: bytes) -> str:
    from cryptography.hazmat.primitives import hashes

    return x509.load_pem_x509_certificate(pem).fingerprint(hashes.SHA256()).hex()


def test_another_issuer_takes_two(app: Flask) -> None:
    moved, _crl, _serial = _elsewhere(app)
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        with pytest.raises(authorities.AuthorityError) as caught:
            authorities.update_certificate(
                session, ca, actor=FIRST, data=moved, expected_sha256=_sha(moved)
            )
        assert caught.value.code == "needs-second"
        session.rollback()
    first, second = _client(app, FIRST), _client(app, SECOND)
    page = first.post(
        "/ca/authorities/issuing-classical/update",
        data={"pem": moved.decode(), "sha256": _sha(moved)},
    )
    assert page.headers["Location"].endswith("issuing-classical")
    assert done_code(first) == "proposed"
    with app.app_context():
        ca = authorities.find(get_session(), "issuing-classical")
        assert ca is not None
        assert ca.parent is not None
        assert ca.parent.name == "root-classical"
    shown = second.get("/ca/authorities/issuing-classical").get_data(as_text=True)
    assert "New issuer for issuing-classical proposed" in shown
    (proposal,) = _open(app)
    assert _approve(app, proposal, FIRST) == "own"
    assert _approve(app, proposal, SECOND) == "done"
    with app.app_context():
        ca = authorities.find(get_session(), "issuing-classical")
        assert ca is not None
        assert ca.parent is not None
        assert ca.parent.name == "offline"


def _open(app: Flask) -> list[int]:
    with app.app_context():
        return [p.id for p in dual.pending(get_session())]


def test_another_issuer_on_the_api(app: Flask) -> None:
    moved, _crl, _serial = _elsewhere(app)
    headers = api_headers(app, FIRST, ("ca",))
    client = app.test_client()
    answer = client.put(
        "/api/v1/authorities/issuing-classical",
        json={"certificate": moved.decode(), "sha256": _sha(moved)},
        headers=headers,
    )
    assert answer.status_code == 202
    assert (answer.get_json()["kind"], answer.get_json()["issuer"]) == ("ca.update", "offline")


def test_a_ceremony_crl_revokes_only_its_issuers_certificates(
    app: Flask, keys: SignerStore
) -> None:
    moved, crl, serial = _elsewhere(app)
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        offline = authorities.find(session, "offline")
        assert ca is not None
        assert offline is not None
        authorities.update_certificate(
            session, ca, actor=SECOND, data=moved, expected_sha256=_sha(moved), approved=True
        )
        session.commit()
        revocation.import_crl(session, offline, actor=FIRST, data=crl)
        session.commit()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        assert ca.revoked_at is not None
        assert ca.revoked_through_id == offline.id
    publish(app, keys.store)  # type: ignore[arg-type]
    with app.app_context():
        session = get_session()
        root = authorities.find(session, "root-classical")
        assert root is not None
        der = session.scalars(
            select(CRL.crl).where(CRL.authority_id == root.id).order_by(CRL.number.desc())
        ).first()
        assert der is not None
        listed = x509.load_der_x509_crl(der).get_revoked_certificate_by_serial_number(serial)
        assert listed is None
    # Two CA administrators revoke it where a signer lists it.
    assert _approve(app, _propose_revocation(app), SECOND) == "done"
    publish(app, keys.store)  # type: ignore[arg-type]
    with app.app_context():
        session = get_session()
        root = authorities.find(session, "root-classical")
        assert root is not None
        der = session.scalars(
            select(CRL.crl).where(CRL.authority_id == root.id).order_by(CRL.number.desc())
        ).first()
        assert der is not None
        assert x509.load_der_x509_crl(der).get_revoked_certificate_by_serial_number(serial)


def test_the_signer_lists_only_what_its_ca_issued(app: Flask, keys: SignerStore) -> None:
    """A certificate filed under a CA that it did not issue stops its CRL."""
    moved, _crl, _serial = _elsewhere(app)
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text(
                "INSERT INTO earlier_ca_certificates (authority_id, issuer_id, certificate,"
                " fingerprint, serial, not_after) SELECT id, parent_id, :der, :fingerprint,"
                " serial, not_after FROM certificate_authorities"
                " WHERE name = 'issuing-ml-dsa'"
            ),
            {
                "der": x509.load_pem_x509_certificate(moved).public_bytes(Encoding.DER),
                "fingerprint": b"\x03" * 32,
            },
        )
    publish(app, keys.store)  # type: ignore[arg-type]
    reasons = [d.get("reason", "") for _a, _actor, d in _actions(app, "crl.sign")]
    assert any("holds a certificate this CA did not issue" in r for r in reasons)


def _proposal_status(app: Flask, number: int) -> str:
    with app.app_context():
        proposal = get_session().get(Proposal, number)
        assert proposal is not None
        return proposal.status


def _propose_move(app: Flask, moved: bytes) -> int:
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        proposal = dual.propose_update(
            session, ca, user=_user(FIRST), actor=FIRST, data=moved, expected_sha256=_sha(moved)
        )
        session.commit()
        return proposal.id


def test_a_revocation_ends_another_issuer_proposed(app: Flask) -> None:
    moved, _crl, _serial = _elsewhere(app)
    move = _propose_move(app, moved)
    # Proposing another issuer never holds a revocation back.
    revoke = _propose_revocation(app)
    assert _approve(app, revoke, SECOND) == "done"
    assert _proposal_status(app, move) == "ended"
    assert _approve(app, move, SECOND) == "closed"
    with app.app_context():
        ca = authorities.find(get_session(), "issuing-classical")
        assert ca is not None
        assert ca.parent is not None
        assert ca.parent.name == "root-classical"
    assert dual.END in [a for a, _actor, _d in _actions(app, "dual.")]


def test_a_change_of_issuer_is_never_a_revocation(app: Flask) -> None:
    moved, _crl, _serial = _elsewhere(app)
    assert _approve(app, _propose_move(app, moved), SECOND) == "done"
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        with pytest.raises(dual.DualError):
            dual.revocation_record(session, ca)


def test_another_issuer_refused_since_is_not_carried_out(app: Flask) -> None:
    moved, _crl, _serial = _elsewhere(app)
    move = _propose_move(app, moved)
    _sql(app, "UPDATE certificate_authorities SET revoked_at = now() WHERE name = 'offline'")
    assert _approve(app, move, SECOND) == "stale"
    assert _proposal_status(app, move) == "open"


# What the review of the decision of 2026-12-18 found ------------------------------------


def _offline_with_moved(app: Flask) -> dict[str, Any]:
    kept: dict[str, Any] = {}
    moved, _crl, _serial = _elsewhere(app, kept)
    assert _approve(app, _propose_move(app, moved), SECOND) == "done"
    return kept


def _reencoded(kept: dict[str, Any]) -> x509.Certificate:
    """The offline root again, its name in another string type, for the same key."""
    import datetime

    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.name import _ASN1Type
    from cryptography.x509.oid import NameOID

    root: x509.Certificate = kept["root"]
    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Offline root", _type=_ASN1Type.PrintableString)]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(root.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(root.not_valid_before_utc + datetime.timedelta(seconds=5))
        .not_valid_after(root.not_valid_after_utc)
    )
    for extension in root.extensions:
        builder = builder.add_extension(extension.value, critical=extension.critical)
    return builder.sign(kept["key"], hashes.SHA384())


def test_a_renewal_keeps_the_name_as_encoded(app: Flask) -> None:
    from cryptography.hazmat.primitives import hashes

    renewed = _reencoded(_offline_with_moved(app))
    pem = renewed.public_bytes(Encoding.PEM)
    with app.app_context():
        session = get_session()
        offline = authorities.find(session, "offline")
        assert offline is not None
        with pytest.raises(authorities.AuthorityError) as caught:
            authorities.update_certificate(
                session,
                offline,
                actor=FIRST,
                data=pem,
                expected_sha256=renewed.fingerprint(hashes.SHA256()).hex(),
            )
        assert caught.value.code == "other-subject"


def test_the_signer_reads_what_its_ca_issued_under_an_earlier_name(app: Flask) -> None:
    """Renewed before names were kept byte for byte, a CA still makes its CRLs."""
    from cryptography.hazmat.primitives import hashes

    from aineca.signer import publication

    kept = _offline_with_moved(app)
    renewed = _reencoded(kept)
    root: x509.Certificate = kept["root"]
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text(
                "INSERT INTO earlier_ca_certificates (authority_id, issuer_id, certificate,"
                " fingerprint, serial, not_after) SELECT id, NULL, certificate, fingerprint,"
                " serial, not_after FROM certificate_authorities WHERE name = 'offline'"
            )
        )
        connection.execute(
            text(
                "UPDATE certificate_authorities SET certificate = :der, fingerprint = :sha"
                " WHERE name = 'offline'"
            ),
            {
                "der": renewed.public_bytes(Encoding.DER),
                "sha": renewed.fingerprint(hashes.SHA256()),
            },
        )
    with app.app_context():
        session = get_session()
        offline = authorities.find(session, "offline")
        assert offline is not None
        given = publication._given_to_cas(session, offline)
        assert [ca.name for cas in given.values() for ca in cas] == ["issuing-classical"]
        # Without the certificate under which it issued, it is not its own.
        session.execute(
            text("DELETE FROM earlier_ca_certificates WHERE fingerprint = :sha"),
            {"sha": root.fingerprint(hashes.SHA256())},
        )
        with pytest.raises(Exception, match="did not issue"):
            publication._given_to_cas(session, offline)
        session.rollback()


def test_a_ca_a_signer_held_is_never_removed(app: Flask) -> None:
    _elsewhere(app)
    with app.app_context():
        session = get_session()
        offline = authorities.find(session, "offline")
        assert offline is not None
        session.execute(
            text(
                "INSERT INTO signer_keys (public_key_sha256, key_store, key_id)"
                " VALUES (:sha, 'gone', 'k')"
            ),
            {"sha": offline.public_key_sha256},
        )
        with pytest.raises(authorities.AuthorityError) as caught:
            authorities.remove(session, offline, actor=FIRST)
        assert caught.value.code == "served"
        session.rollback()


def test_a_ca_with_earlier_certificates_is_never_removed(app: Flask) -> None:
    import datetime

    from cryptography.hazmat.primitives import hashes

    kept: dict[str, Any] = {}
    _elsewhere(app, kept)
    root: x509.Certificate = kept["root"]
    builder = (
        x509.CertificateBuilder()
        .subject_name(root.subject)
        .issuer_name(root.subject)
        .public_key(root.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(root.not_valid_before_utc + datetime.timedelta(seconds=5))
        .not_valid_after(root.not_valid_after_utc)
    )
    for extension in root.extensions:
        builder = builder.add_extension(extension.value, critical=extension.critical)
    renewed = builder.sign(kept["key"], hashes.SHA384())
    with app.app_context():
        session = get_session()
        offline = authorities.find(session, "offline")
        assert offline is not None
        authorities.update_certificate(
            session,
            offline,
            actor=FIRST,
            data=renewed.public_bytes(Encoding.PEM),
            expected_sha256=renewed.fingerprint(hashes.SHA256()).hex(),
        )
        session.commit()
        with pytest.raises(authorities.AuthorityError) as caught:
            authorities.remove(session, offline, actor=FIRST)
        assert caught.value.code == "earlier"
        session.rollback()


def _import_ceremony(app: Flask, crl: bytes) -> None:
    with app.app_context():
        session = get_session()
        offline = authorities.find(session, "offline")
        assert offline is not None
        revocation.import_crl(session, offline, actor=FIRST, data=crl)
        session.commit()


def test_a_ceremony_keeps_its_key_reason(app: Flask) -> None:
    moved, crl, _serial = _elsewhere(app)
    assert _approve(app, _propose_move(app, moved), SECOND) == "done"
    _import_ceremony(app, crl)
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        proposal = dual.propose_revocation(
            session, ca, user=_user(FIRST), actor=FIRST, reason="superseded"
        )
        session.commit()
        number = proposal.id
    assert _approve(app, number, SECOND) == "done"
    with app.app_context():
        ca = authorities.find(get_session(), "issuing-classical")
        assert ca is not None
        assert (ca.revocation_reason, ca.revoked_through_id) == ("key_compromise", None)


def test_a_ceremony_ends_another_issuer_proposed(app: Flask) -> None:
    moved, crl, _serial = _elsewhere(app)
    assert _approve(app, _propose_move(app, moved), SECOND) == "done"
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        proposal = Proposal(
            kind=dual.MOVE_CA,
            authority=ca,
            content={"certificate": "", "issuer": "root-classical", "not_after": ""},
            content_sha256=b"\x04" * 32,
            reason="",
            proposed_by_id=_user(FIRST).id,
            status="open",
        )
        session.add(proposal)
        session.commit()
        number = proposal.id
    _import_ceremony(app, crl)
    assert _proposal_status(app, number) == "ended"


def test_an_import_before_the_upgrade_still_counts(app: Flask) -> None:
    """A CA revoked by a ceremony before: every issuer lists it, as then."""
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        with pytest.raises(dual.DualError):
            dual.revocation_record(session, ca)
        audit.record(
            session,
            actor=FIRST,
            action="crl.import",
            target="ca:root-classical",
            details={"number": 2, "revoked": [ca.name], "scope": "issuer"},
        )
        session.flush()
        # Recorded since: for its own issuer only.
        with pytest.raises(dual.DualError):
            dual.revocation_record(session, ca)
        entry = audit.record(
            session,
            actor=FIRST,
            action="crl.import",
            target="ca:root-classical",
            details={"number": 1, "revoked": [ca.name]},
        )
        session.flush()
        assert dual.revocation_record(session, ca) == [entry.seq]
        # Not once an imported CRL revoked it for its own issuer only.
        offline = authorities.find(session, "root-ml-dsa")
        assert offline is not None
        ca.revoked_through_id = offline.id
        with pytest.raises(dual.DualError):
            dual.revocation_record(session, ca)
        session.rollback()


# What the fourth review found ------------------------------------------------------------


def test_a_ca_its_signer_made_a_crl_for_is_never_removed(app: Flask, keys: SignerStore) -> None:
    """Its signer gone from the list of keys, a CRL it made still tells."""
    _elsewhere(app)
    with app.app_context():
        session = get_session()
        offline = authorities.find(session, "offline")
        assert offline is not None
        last = session.scalars(select(CRL).order_by(CRL.id.desc()).limit(1)).first()
        if last is None:
            publish(app, keys.store)  # type: ignore[arg-type]
            last = session.scalars(select(CRL).order_by(CRL.id.desc()).limit(1)).first()
        assert last is not None
        session.add(
            CRL(
                authority_id=offline.id,
                number=1,
                this_update=last.this_update,
                next_update=last.next_update,
                crl=last.crl,
                fingerprint=b"\x05" * 32,
                entries=0,
                entries_sha256=last.entries_sha256,
                imported=False,
            )
        )
        session.flush()
        with pytest.raises(authorities.AuthorityError) as caught:
            authorities.remove(session, offline, actor=FIRST)
        assert caught.value.code == "served"
        session.rollback()


def test_a_revocation_by_one_before_the_upgrade_still_counts(app: Flask) -> None:
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        entry = audit.record(
            session,
            actor=FIRST,
            action="ca.revoke",
            target="ca:issuing-classical",
            details={"name": ca.name, "reason": "superseded", "same_key": []},
        )
        session.flush()
        assert dual.revocation_record(session, ca) == [entry.seq]
        session.rollback()


def test_a_revocation_the_signers_find_no_record_of_is_done_again(app: Flask) -> None:
    _sql(
        app,
        "UPDATE certificate_authorities SET revoked_at = now(), revocation_reason ="
        " 'superseded' WHERE name = 'issuing-classical'",
    )
    shown = _client(app, FIRST).get("/ca/authorities/issuing-classical").get_data(as_text=True)
    assert "find no record of this revocation" in shown
    assert _approve(app, _propose_revocation(app), SECOND) == "done"
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        assert dual.has_revocation_record(session, ca)
        with pytest.raises(revocation.RevocationError) as caught:
            revocation.check_revocable(session, ca, "superseded")
        assert caught.value.code == "revoked"
        session.rollback()
