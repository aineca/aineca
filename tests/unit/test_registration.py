# SPDX-License-Identifier: GPL-3.0-or-later
"""Requests, approvals, issuance by the signer, and revocation."""

from __future__ import annotations

import datetime
import os
import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from flask import Flask, g
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ProgrammingError

from aineca import audit, registration, settings, subscribers
from aineca.auth import accounts
from aineca.db import get_engine, get_session
from aineca.jobs import SERIALIZER, get_redis
from aineca.jobs.names import signer_queue
from aineca.models.ra import Certificate, CertificateRequest, RequestApproval, SignerKey
from aineca.profiles import ProfileError
from aineca.profiles import store as profile_store
from aineca.signer import jobs, service
from aineca.signer import main as signer_main
from tests.conftest import make_app, role_for, sign_in
from tests.registration import (
    STORE,
    SignerStore,
    add_profile,
    allow,
    approve,
    attach_everywhere,
    certificate_of,
    file_request,
    install,
    make_csr,
    rule,
    run_signer,
    signer_store,
)

pytestmark = pytest.mark.services
CSR = make_csr("www.example.org", ["www.example.org"])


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


def _sql(app: Flask, statement: str, **values: Any) -> None:
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text(statement), values)


def _audit(app: Flask, prefix: str) -> list[tuple[str, str, str, dict[str, Any]]]:
    with app.app_context():
        entries = audit.list_entries(get_session(), audit.EntryFilter(), 500)
        return [
            (e.action, e.outcome, e.target, e.details)
            for e in reversed(entries)
            if e.action.startswith(prefix)
        ]


def _request(app: Flask, number: int) -> CertificateRequest:
    with app.app_context():
        request = get_session().get(CertificateRequest, number)
        assert request is not None
        return request


def _refused(app: Flask, number: int, officer: str = "rita", **more: Any) -> str:
    with pytest.raises(registration.RegistrationError) as caught:
        approve(app, number, officer, **more)
    return caught.value.code


# Issuance ------------------------------------------------------------------------------


def test_from_request_to_certificate(app: Flask, keys: SignerStore) -> None:
    number = file_request(app, "sam", CSR, names={"dns": ["api.example.org"]}, days=30)
    assert approve(app, number, "rita")
    run_signer(app)
    row = certificate_of(app, number)
    certificate = x509.load_der_x509_certificate(row.certificate)
    certificate.verify_directly_issued_by(keys.hierarchies["classical"].issuing)
    names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert names.get_values_for_type(x509.DNSName) == ["www.example.org", "api.example.org"]
    lifetime = certificate.not_valid_after_utc - certificate.not_valid_before_utc
    assert lifetime == datetime.timedelta(days=30)
    assert f"{certificate.serial_number:x}" == row.serial
    with app.app_context():
        assert registration.chain(get_session().merge(row))[0] == row.certificate
    steps = [a for a, _o, _t, _d in _audit(app, "")][-3:]
    assert steps == ["request.create", "request.approve", "certificate.issue"]
    issued = _audit(app, "certificate.issue")[0]
    assert issued[1:3] == ("done", f"certificate:{row.serial}")
    assert issued[3]["request"] == number


@pytest.mark.parametrize(
    "key",
    [
        ec.generate_private_key(ec.SECP521R1()),
        rsa.generate_private_key(65537, 3072),
        mldsa.MLDSA65PrivateKey.generate(),
        mldsa.MLDSA87PrivateKey.generate(),
    ],
    ids=["ec-p521", "rsa-3072", "ml-dsa-65", "ml-dsa-87"],
)
def test_the_key_chooses_the_hierarchy(app: Flask, keys: SignerStore, key: Any) -> None:
    number = file_request(app, "sam", make_csr(dns=["www.example.org"], key=key))
    approve(app, number, "rita")
    run_signer(app)
    certificate = x509.load_der_x509_certificate(certificate_of(app, number).certificate)
    name = "ml-dsa" if "mldsa" in type(key).__module__ else "classical"
    certificate.verify_directly_issued_by(keys.hierarchies[name].issuing)
    assert certificate.public_key() == key.public_key()


def test_extensions_in_the_request_are_ignored(app: Flask) -> None:
    csr = make_csr(
        dns=["www.example.org"],
        extensions=[
            x509.BasicConstraints(ca=True, path_length=None),
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CODE_SIGNING]),
        ],
    )
    number = file_request(app, "sam", csr)
    approve(app, number, "rita")
    run_signer(app)
    extensions = x509.load_der_x509_certificate(certificate_of(app, number).certificate).extensions
    assert not extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    purposes = extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(purposes) == [x509.ExtendedKeyUsageOID.SERVER_AUTH]


def test_the_same_request_sent_twice_is_filed_once(app: Flask) -> None:
    first = file_request(app, "sam", CSR)
    assert file_request(app, "sam", CSR) == first
    other = file_request(app, "sam", CSR, comment="for the other server")
    assert other != first
    approve(app, first, "rita")
    assert file_request(app, "sam", CSR) == first  # approved, still waiting for the signer
    run_signer(app)
    assert file_request(app, "sam", CSR) not in {first, other}


def test_a_request_queued_twice_is_issued_once(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    approve(app, number, "rita")
    with app.app_context():
        request = get_session().get(CertificateRequest, number)
        assert request is not None
        assert registration.send(get_session(), request)
    run_signer(app)
    assert certificate_of(app, number)
    assert len(_audit(app, "certificate.issue")) == 1


def _signer_worker() -> signer_main.SignerWorker:
    return signer_main.SignerWorker(
        [signer_queue(STORE)],
        connection=get_redis(),
        serializer=SERIALIZER,
        job_class=signer_main.SignerJob,
    )


def test_the_signer_signs_in_its_own_process_one_context_per_job(
    app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No process per job, which PKCS#11 would not follow; a failed job spoils no other."""
    # Told apart by their comments, so that each one is filed.
    numbers = [file_request(app, "sam", CSR, comment=f"copy {n}") for n in range(3)]
    for number in numbers:
        assert approve(app, number, "rita")
    _sql(app, "UPDATE certificate_requests SET days = 5000 WHERE id = :id", id=numbers[0])
    closed: list[object] = []
    app.teardown_appcontext(lambda _exc: closed.append(g._get_current_object()))

    def no_fork() -> int:
        raise AssertionError("the signer made a process for a job")

    monkeypatch.setattr(os, "fork", no_fork)
    monkeypatch.setattr(signer_main.SignerWorker, "_install_signal_handlers", lambda _self: None)
    limits: list[float] = []
    backstop = signer_main._backstop

    def watched(seconds: float, what: str) -> Any:
        limits.append(seconds)
        return backstop(seconds, what)

    monkeypatch.setattr(signer_main, "_backstop", watched)
    with app.app_context():
        outer = g._get_current_object()
        _signer_worker().work(burst=True)
        # Each job, and the maintenance, in a context of its own.
        assert len(closed) >= len(numbers) + 1
        assert len({id(each) for each in closed}) == len(closed)
        assert outer not in closed
    # Issuance, then publication, each with its own limit and the margin.
    assert limits.count(300 + signer_main.STUCK_AFTER) == len(numbers)
    assert set(limits) <= {300 + signer_main.STUCK_AFTER, 600 + signer_main.STUCK_AFTER}
    assert _request(app, numbers[0]).status == "failed"
    for number in numbers[1:]:
        assert certificate_of(app, number)


def test_a_stuck_job_ends_the_signer(monkeypatch: pytest.MonkeyPatch) -> None:
    """Past its limit and the margin, the process ends; systemd starts it again."""
    ended = threading.Event()
    status: list[int] = []

    def end(code: int) -> None:
        status.append(code)
        ended.set()

    monkeypatch.setattr(os, "_exit", end)
    with signer_main._backstop(0.05, "job stuck"):
        assert ended.wait(5)
    assert status == [signer_main.EXIT_STUCK]
    with signer_main._backstop(0.2, "job quick"):
        pass
    time.sleep(0.4)
    assert status == [signer_main.EXIT_STUCK]


def _signer_refuses(app: Flask, number: int, why: str) -> None:
    with app.app_context(), pytest.raises(jobs.IssuanceError, match=why):
        jobs.issue_certificate(number)
    request = _request(app, number)
    assert request.status == "failed"
    assert why in request.failure
    action, outcome, target, details = _audit(app, "certificate.issue")[-1]
    assert (action, outcome, target) == ("certificate.issue", "refused", f"request:{number}")
    assert why in details["reason"]
    with app.app_context():
        assert get_session().query(Certificate).count() == 0


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ("decided_by_id = requester_id", "approved their own request"),
        ("days = 5000", "days"),
        ('identity = \'{"subject": {}, "san": {"dns": ["evil.test"]}}\'', "not the one"),
        ('names = \'{"dns": ["evil.test"]}\'', "not the one"),
        (
            "authority_id = (SELECT id FROM certificate_authorities WHERE name = 'root-classical')",
            "does not issue from this CA",
        ),
    ],
)
def test_the_signer_checks_the_database_again(app: Flask, change: str, why: str) -> None:
    number = file_request(app, "sam", CSR)
    approve(app, number, "rita")
    _sql(app, f"UPDATE certificate_requests SET {change} WHERE id = :id", id=number)  # noqa: S608
    _signer_refuses(app, number, why)


def test_the_signer_refuses_a_profile_disabled_meanwhile(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    approve(app, number, "rita")
    _sql(app, "UPDATE profiles SET active = false")
    _signer_refuses(app, number, "disabled")


def test_the_signer_refuses_a_version_of_another_profile(app: Flask) -> None:
    add_profile(app, "other")
    number = file_request(app, "sam", CSR)
    approve(app, number, "rita")
    _sql(
        app,
        "UPDATE certificate_requests SET profile_version_id = (SELECT v.id FROM profile_versions v"
        " JOIN profiles p ON p.id = v.profile_id WHERE p.name = 'other'"
        " ORDER BY v.number LIMIT 1) WHERE id = :id",
        id=number,
    )
    _signer_refuses(app, number, "another profile")


def _forge_approval(app: Flask, number: int, officer: str) -> None:
    """What the web tier's database role can do without an officer."""
    with app.app_context():
        session = get_session()
        request = session.get(CertificateRequest, number)
        user = accounts.find(session, officer)
        assert request is not None
        assert user is not None
        session.add(RequestApproval(request_id=number, round=request.round, officer_id=user.id))
        session.commit()


def test_the_signer_refuses_an_approval_the_audit_chain_lacks(app: Flask) -> None:
    """An approval row written straight into the database is not counted."""
    model = file_request(app, "sam", CSR)
    approve(app, model, "rita")
    number = file_request(app, "sam", CSR, comment="another")
    # Request "number" made to look like "model", approved, without any decision.
    _sql(
        app,
        "UPDATE certificate_requests r SET status = 'approved', identity = m.identity, "
        "key_type = m.key_type, profile_version_id = m.profile_version_id, "
        "authority_id = m.authority_id, decided_by_id = m.decided_by_id "
        "FROM certificate_requests m WHERE m.id = :model AND r.id = :id",
        model=model,
        id=number,
    )
    _forge_approval(app, number, "rita")
    _signer_refuses(app, number, "without their entry in the audit chain")


def test_the_entry_must_be_of_this_round_and_officer(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    approve(app, number, "rita")
    _sql(app, "UPDATE certificate_requests SET round = round + 1 WHERE id = :id", id=number)
    _sql(app, "UPDATE request_approvals SET round = round + 1 WHERE request_id = :id", id=number)
    _signer_refuses(app, number, "without their entry in the audit chain")


def test_the_signer_checks_the_chain_up_to_the_approval(app: Flask) -> None:
    """An entry after the last checkpoint counts only if the links up to it hold."""
    number = file_request(app, "sam", CSR)
    approve(app, number, "rita")
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text("ALTER TABLE audit_entries DISABLE TRIGGER USER"))
        connection.execute(text("UPDATE audit_entries SET actor = 'forger' WHERE seq = 1"))
        connection.execute(text("ALTER TABLE audit_entries ENABLE TRIGGER USER"))
    _signer_refuses(app, number, "the audit chain does not verify: entry 1 was changed")


def test_an_approval_holds_for_what_was_approved_only(app: Flask) -> None:
    """Another key and identity put in an approved request: its entry no longer fits."""
    number = file_request(app, "sam", CSR)
    approve(app, number, "rita")
    other = file_request(app, "sam", make_csr("www.example.org", ["www.example.org"]))
    _sql(
        app,
        "UPDATE certificate_requests r SET csr = o.csr, public_key_sha256 = o.public_key_sha256,"
        " identity = o.identity, names = o.names FROM certificate_requests o"
        " WHERE o.id = :other AND r.id = :id",
        other=other,
        id=number,
    )
    _signer_refuses(app, number, "without their entry in the audit chain")


def test_a_refused_round_is_not_approved_again_by_itself(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    approve(app, number, "rita")
    _sql(app, "UPDATE profiles SET active = false")
    run_signer(app)
    assert _request(app, number).status == "failed"
    _sql(app, "UPDATE profiles SET active = true")
    _sql(app, "UPDATE certificate_requests SET status = 'approved' WHERE id = :id", id=number)
    _signer_refuses(app, number, "without their entry in the audit chain")


@pytest.mark.parametrize(
    "change",
    [
        "outcome = 'refused'",
        "details = jsonb_set(details, '{round}', '\"1\"')",
        "details = jsonb_set(details, '{officer_id}', 'true')",
        "details = details - 'decision_sha256'",
        "target = 'request:999'",
    ],
)
def test_only_a_fitting_entry_counts(app: Flask, change: str) -> None:
    number = file_request(app, "sam", CSR)
    approve(app, number, "rita")
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text("ALTER TABLE audit_entries DISABLE TRIGGER USER"))
        connection.execute(
            text(f"UPDATE audit_entries SET {change} WHERE action = 'request.approve'")  # noqa: S608
        )
        connection.execute(text("ALTER TABLE audit_entries ENABLE TRIGGER USER"))
    _signer_refuses(app, number, "without their entry in the audit chain")


def test_the_signer_checks_what_was_added_since_its_last_check(app: Flask) -> None:
    first = file_request(app, "sam", CSR)
    approve(app, first, "rita")
    run_signer(app)
    assert certificate_of(app, first)
    second = file_request(app, "sam", CSR)  # entries after the first check
    with app.app_context(), get_engine().begin() as connection:
        seq = connection.scalar(text("SELECT max(seq) FROM audit_entries"))
        connection.execute(text("ALTER TABLE audit_entries DISABLE TRIGGER USER"))
        connection.execute(
            text("UPDATE audit_entries SET actor = 'forger' WHERE seq = :seq"), {"seq": seq}
        )
        connection.execute(text("ALTER TABLE audit_entries ENABLE TRIGGER USER"))
    approve(app, second, "rita")
    with (
        app.app_context(),
        pytest.raises(jobs.IssuanceError, match=f"does not verify: entry {seq} was changed"),
    ):
        jobs.issue_certificate(second)
    assert _request(app, second).status == "failed"


def test_the_signer_ignores_requests_nobody_approved(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    with app.app_context():
        assert jobs.issue_certificate(number) is None
        assert jobs.issue_certificate(9999) is None
    assert _request(app, number).status == "pending"


def test_a_refused_request_can_be_approved_again(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    approve(app, number, "rita")
    _sql(app, "UPDATE profiles SET active = false")
    run_signer(app)
    assert _request(app, number).status == "failed"
    _sql(app, "UPDATE profiles SET active = true")
    approve(app, number, "rita")
    run_signer(app)
    assert certificate_of(app, number)
    assert _request(app, number).failure == ""


def test_the_signer_role_is_enough_and_no_more(app: Flask, database_url: str) -> None:
    role = role_for(database_url, "aineca-signer-ra-test")
    number = file_request(app, "sam", CSR)
    approve(app, number, "rita")
    _sql(app, f'DROP ROLE IF EXISTS "{role}"')
    _sql(app, f'CREATE ROLE "{role}" LOGIN')
    try:
        result = app.test_cli_runner().invoke(args=["db", "grant-signer", role])
        assert result.exit_code == 0, result.output
        url = make_url(database_url).update_query_dict({"options": f"-c role={role}"})
        signer = make_app(DATABASE_URL=url.render_as_string(hide_password=False))
        with signer.app_context():
            assert service.register_keys(service.current_store())
            assert jobs.issue_certificate(number)
            for statement in (
                "SELECT * FROM users",
                "SELECT password_hash FROM users",
                "SELECT * FROM web_sessions",
                "UPDATE certificate_requests SET decided_by_id = 1",
                "UPDATE certificates SET revoked_at = NULL",
                "INSERT INTO profiles (name) VALUES ('x')",
            ):
                with (
                    pytest.raises(ProgrammingError, match="permission denied"),
                    get_engine().begin() as connection,
                ):
                    connection.execute(text(statement))
    finally:
        _sql(app, f'DROP OWNED BY "{role}"')
        _sql(app, f'DROP ROLE "{role}"')
    assert certificate_of(app, number)


# Filing --------------------------------------------------------------------------------


def _problems(app: Flask, csr: bytes = CSR, **more: Any) -> set[tuple[str, str]]:
    with pytest.raises(ProfileError) as caught:
        file_request(app, "sam", csr, **more)
    return {(p.field, p.code) for p in caught.value.problems}


def test_requests_refused_when_filed(app: Flask) -> None:
    add_profile(app, "other")
    assert _problems(app, profile="other") == {("profile", "profile")}
    assert _problems(app, profile="missing") == {("profile", "profile")}
    assert _problems(app, days=0) == {("days", "days")}
    assert _problems(app, days=5000) >= {("days", "days"), ("days", "outlives")}
    assert _problems(app, comment="x" * 2001) == {("comment", "too-long")}
    add_profile(app, "classic", authorities={"classical": "issuing-classical"})
    allow(app, "sam", ["classic", "web"])
    pq = make_csr(dns=["www.example.org"], key=mldsa.MLDSA65PrivateKey.generate())
    assert _problems(app, pq, profile="classic") == {("csr", "no-authority")}
    _sql(app, "UPDATE profiles SET active = false")
    assert _problems(app) == {("profile", "profile")}


def test_absurd_validity_is_refused(app: Flask) -> None:
    """Longer than a calendar holds: refused like any other, without an error."""
    for days in (2**31, 10**30, -(10**30)):
        assert ("days", "days") in _problems(app, days=days)


def test_a_compromised_key_is_never_certified_again(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    waiting = file_request(app, "sam", CSR, comment="another")
    approve(app, number, "rita")
    run_signer(app)
    with app.app_context():
        certificate = get_session().get(CertificateRequest, number).certificate  # type: ignore[union-attr]
        registration.revoke(get_session(), certificate, actor="rita", reason="key_compromise")  # type: ignore[arg-type]
        get_session().commit()
    assert _problems(app) == {("csr", "compromised")}
    with pytest.raises(ProfileError):
        approve(app, waiting, "rita")


# Deciding ------------------------------------------------------------------------------


def test_self_approval_is_a_profile_setting(app: Flask) -> None:
    sign_in(app, app.test_client(), "both", ("ra", "subscriber"))
    attach_everywhere(app, "both")
    add_profile(app, "lax")
    with app.app_context():
        session = get_session()
        settings.put(session, settings.SELF_APPROVAL, True)
        session.commit()
    rule(app, "lax", 1, [], self_approval=True)
    allow(app, "both", ["web", "lax"])
    assert _refused(app, file_request(app, "both", CSR), "both") == "self-approval"
    number = file_request(app, "both", CSR, "lax")
    approve(app, number, "both")
    run_signer(app)
    assert certificate_of(app, number)
    assert _request(app, number).self_approved
    assert _audit(app, "request.approve")[-1][3]["self_approved"] is True
    allowed = _audit(app, "profile.self-approval")
    assert [(a, t) for a, _o, t, _d in allowed] == [("profile.self-approval.allow", "profile:lax")]


def test_approval_holds_for_the_version_seen(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    with app.app_context():
        session = get_session()
        profile = profile_store.find(session, "web")
        assert profile is not None
        content = {
            **profile.current.content,
            "subject": {"O": {"rule": "fixed", "value": "New"}, "CN": {"rule": "optional"}},
        }
        profile_store.update(session, profile, actor="tests", base=1, content=content)
        session.commit()
    assert _refused(app, number, version=1) == "stale"
    approve(app, number, "rita", version=2)
    run_signer(app)
    assert certificate_of(app, number).subject == "CN=www.example.org,O=New"


def test_approvals_refused(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert _refused(app, number, reason="x" * 2001) == "too-long"
    _sql(app, "UPDATE users SET active = false WHERE username = 'sam'")
    assert _refused(app, number) == "not-allowed"
    _sql(app, "UPDATE users SET active = true")
    allow(app, "sam", [])
    assert _refused(app, number) == "not-allowed"
    allow(app, "sam", ["web"])
    _sql(app, "DELETE FROM signer_keys")
    assert _refused(app, number) == "no-signer"
    _sql(app, "UPDATE profiles SET active = false")
    assert _refused(app, number) == "profile-disabled"
    assert _audit(app, "request.approve") == []


def test_reject_and_cancel(app: Flask) -> None:
    first = file_request(app, "sam", CSR)
    second = file_request(app, "sam", CSR, comment="another")
    with app.app_context():
        session = get_session()
        rita = accounts.find(session, "rita")
        assert rita is not None
        rejected, cancelled = (session.get(CertificateRequest, n) for n in (first, second))
        assert rejected is not None
        assert cancelled is not None
        with pytest.raises(registration.RegistrationError, match="why"):
            registration.reject(session, rejected, rita, actor="rita", reason=" ")
        registration.reject(session, rejected, rita, actor="rita", reason="Who are you?")
        registration.cancel(session, cancelled, actor="sam")
        session.commit()
        assert not registration.send(session, rejected)
        with pytest.raises(registration.RegistrationError, match="rejected"):
            registration.cancel(session, rejected, actor="sam")
    assert _refused(app, first) == "status"
    assert _refused(app, second) == "status"
    assert "Who are you?" not in str(_audit(app, "request."))


def test_the_queue_may_be_down(app: Flask, monkeypatch: pytest.MonkeyPatch) -> None:
    from redis.exceptions import ConnectionError as RedisConnectionError

    def down(name: str) -> Any:
        raise RedisConnectionError

    number = file_request(app, "sam", CSR)
    with monkeypatch.context() as patch:
        patch.setattr(registration, "get_queue", down)
        assert not approve(app, number, "rita")
    with app.app_context():
        request = get_session().get(CertificateRequest, number)
        assert request is not None
        assert request.status == "approved"
        assert registration.send(get_session(), request)
    run_signer(app)
    assert certificate_of(app, number)


# Certificates --------------------------------------------------------------------------


def test_revocation_is_final(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    approve(app, number, "rita")
    run_signer(app)
    with app.app_context():
        session = get_session()
        certificate = session.get(Certificate, 1)
        assert certificate is not None
        with pytest.raises(registration.RegistrationError, match="reason"):
            registration.revoke(session, certificate, actor="rita", reason="certificate_hold")
        registration.revoke(session, certificate, actor="rita", reason="superseded")
        session.commit()
        assert certificate.state == "revoked"
        with pytest.raises(registration.RegistrationError, match="revoked"):
            registration.revoke(session, certificate, actor="rita", reason="superseded")
    for statement in (
        "UPDATE certificates SET revoked_at = NULL",
        "UPDATE certificates SET subject = 'x'",
        "DELETE FROM certificates",
        "TRUNCATE certificates CASCADE",
    ):
        with pytest.raises(ProgrammingError, match="cannot be changed"):
            _sql(app, statement)
    assert _audit(app, "certificate.revoke")[0][3]["reason"] == "superseded"


def test_signers_list_their_keys(app: Flask, keys: SignerStore) -> None:
    with app.app_context():
        assert service.register_keys(keys.store)
        rows = get_session().query(SignerKey).all()
        assert {r.key_id for r in rows} == {k.key_id for k in keys.store.list_keys()}
    _sql(app, "DROP TABLE signer_keys")
    with app.app_context():
        assert not service.register_keys(keys.store)


# Subscribers ---------------------------------------------------------------------------


def test_officers_manage_pure_subscribers_only(app: Flask) -> None:
    sign_in(app, app.test_client(), "mixed", ("subscriber", "admin"))
    with app.app_context():
        session = get_session()
        user, secret = subscribers.create(
            session,
            actor="rita",
            username="nina",
            display_name="Nina",
            profiles=["web"],
            officer=None,
        )
        assert secret
        assert set(user.role_names) == {"subscriber"}
        assert [p.name for p in subscribers.profiles_of(session, user)] == ["web"]
        with pytest.raises(accounts.AccountError):
            subscribers.set_profiles(session, user, actor="rita", names=["missing"], officer=None)
        with pytest.raises(TypeError):
            subscribers.update(session, user, actor="rita", acting_user=None, roles=["admin"])
        mixed = subscribers.find(session, "mixed", None)
        assert mixed is not None
        for attempt in (
            lambda: subscribers.reset(session, mixed, actor="rita", officer=None),
            lambda: subscribers.update(
                session, mixed, actor="rita", acting_user=None, active=False
            ),
        ):
            with pytest.raises(subscribers.NotManageableError):
                attempt()
        assert subscribers.find(session, "rita", None) is None
        assert [u.username for u in subscribers.list_all(session, None)] == ["mixed", "nina", "sam"]
