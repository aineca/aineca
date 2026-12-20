# SPDX-License-Identifier: GPL-3.0-or-later
"""A revocation, once published, stays published (A2-H1, A2-H2).

The first tests act with the web tier's role as ``db grant-web`` makes it:
whatever it manages to write, what the signers publish next keeps saying
that a revoked certificate or CA is revoked. The others write as the tables'
owner, past the database's own guards, to show that the signers keep it too.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from flask import Flask
from sqlalchemy import Engine, create_engine, make_url, select, text
from sqlalchemy.exc import DBAPIError

from aineca import authorities, registration, revocation
from aineca.db import get_engine, get_session
from aineca.keystore import KeyAlgorithm
from aineca.keystore.software import Argon2Parameters, SoftwareKeyStore
from aineca.models.pki import CertificateAuthority
from aineca.models.ra import Certificate
from aineca.signer import service
from tests.conftest import role_for, sign_in
from tests.dual import revoke_ca
from tests.registration import (
    SECRET,
    SignerStore,
    add_profile,
    allow,
    approve,
    attach_everywhere,
    certificate_of,
    file_request,
    install,
    make_csr,
    publish,
    run_signer,
    signer_store,
)

pytestmark = pytest.mark.services
WEB = "aineca-web-revocation"
PASSWORD = "test-only-role-password"
ISSUING, ROOT = "issuing-classical", "root-classical"


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SignerStore]:
    with signer_store(tmp_path_factory.mktemp("signer") / "store") as made:
        yield made


@pytest.fixture(scope="module")
def ocsp_store(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SoftwareKeyStore]:
    directory = tmp_path_factory.mktemp("ocsp") / "store"
    kdf = Argon2Parameters(iterations=3, memory_kib=65536, lanes=1)
    SoftwareKeyStore.create("ocsp", directory, SECRET, kdf=kdf)
    store = SoftwareKeyStore("ocsp", directory)
    with store.session(SECRET):
        store.generate_key("ocsp-2026", KeyAlgorithm.EC_P384)
        yield store


@pytest.fixture
def app(
    db_app: Flask,
    keys: SignerStore,
    ocsp_store: SoftwareKeyStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[Flask]:
    # Where systemd lets each signer keep what must not live in the database.
    monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path))
    db_app.config.update(
        VALIDATION_URL="http://pki.example.org",
        OCSP_KEYSTORE="ocsp",
        KEYSTORES={"ocsp": {"backend": "software", "directory": str(ocsp_store.directory)}},
    )
    install(db_app, keys)
    add_profile(db_app)
    sign_in(db_app, db_app.test_client(), "sam", ("subscriber",))
    sign_in(db_app, db_app.test_client(), "rita", ("ra",))
    attach_everywhere(db_app, "rita")
    allow(db_app, "sam", ["web"])
    yield db_app
    service.detach()


def _drop(database_url: str, role: str) -> None:
    engine = create_engine(database_url)
    with engine.begin() as connection:
        if connection.execute(
            text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}
        ).scalar():
            connection.execute(text(f'DROP OWNED BY "{role}"'))
            connection.execute(text(f'DROP ROLE "{role}"'))
    engine.dispose()


@pytest.fixture
def web(app: Flask, database_url: str) -> Iterator[Engine]:
    """The database, as the web tier's role signs in to it."""
    role = role_for(database_url, WEB)
    _drop(database_url, role)
    engine = create_engine(database_url)
    with engine.begin() as connection:
        connection.execute(text(f"CREATE ROLE \"{role}\" LOGIN PASSWORD '{PASSWORD}'"))
    engine.dispose()
    result = app.test_cli_runner().invoke(args=["db", "grant-web", role])
    assert result.exit_code == 0, result.output
    url = make_url(database_url).set(username=role, password=PASSWORD)
    as_web = create_engine(url)
    yield as_web
    as_web.dispose()
    _drop(database_url, role)


def _attempt(engine: Engine, statement: str, **values: Any) -> bool:
    """Run one statement in its own transaction; whether the database took it."""
    try:
        with engine.begin() as connection:
            connection.execute(text(statement), values)
    except DBAPIError:
        return False
    return True


def _past_the_guards(app: Flask, statement: str, **values: Any) -> None:
    """Write as the tables' owner, with the owner's triggers off for once."""
    with app.app_context(), get_engine().begin() as connection:
        tables = ("certificate_authorities", "certificates", "crls", "ocsp_responders")
        for table in tables:
            connection.execute(text(f"ALTER TABLE {table} DISABLE TRIGGER USER"))
        connection.execute(text(statement), values)
        for table in tables:
            connection.execute(text(f"ALTER TABLE {table} ENABLE TRIGGER USER"))


def _publish(app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore) -> None:
    """Each signer does its usual rounds, twice, as every ten minutes."""
    for _ in range(2):
        publish(app, keys.store)  # type: ignore[arg-type]
        publish(app, ocsp_store)
    service.attach(keys.store)


def _revoked_certificate(app: Flask) -> Certificate:
    number = file_request(app, "sam", make_csr("www.example.org", ["www.example.org"]))
    assert approve(app, number, "rita")
    run_signer(app)
    certificate = certificate_of(app, number)
    with app.app_context():
        session = get_session()
        found = session.get_one(Certificate, certificate.id)
        registration.revoke(session, found, actor="rita", reason="key_compromise")
        session.commit()
        return found


# The statements of the attack: a second row for the issuing CA, under another
# name, with the same certificate and key, a copy of its OCSP responder, and a
# certificate of the same serial number that is not revoked.
TWIN = (
    "INSERT INTO certificate_authorities (name, parent_id, certificate, fingerprint,"
    " public_key_sha256, subject, serial, algorithm, path_length, not_before, not_after)"
    " SELECT 'twin', parent_id, certificate, sha256(fingerprint), public_key_sha256, subject,"
    " serial, algorithm, path_length, not_before, not_after FROM certificate_authorities"
    " WHERE name = :name"
)
TWIN_RESPONDER = (
    "INSERT INTO ocsp_responders (authority_id, public_key_sha256, serial, certificate,"
    " not_before, not_after) SELECT (SELECT id FROM certificate_authorities WHERE name = 'twin'),"
    " public_key_sha256, serial, certificate, not_before, not_after FROM ocsp_responders"
    " WHERE authority_id = (SELECT id FROM certificate_authorities WHERE name = :name)"
)
TWIN_REQUEST = (
    "INSERT INTO certificate_requests (requester_id, profile_id, profile_version_id,"
    " authority_id, csr, public_key_sha256, key_type, identity, names, days, comment, status,"
    " round, approvals_required, decision_reason, failure, self_approved, decided_by_id,"
    " decided_at) SELECT requester_id, profile_id, profile_version_id,"
    " (SELECT id FROM certificate_authorities WHERE name = 'twin'), csr, public_key_sha256,"
    " key_type, identity, names, days, 'twin', 'issued', round, approvals_required, '', '',"
    " false, decided_by_id, decided_at FROM certificate_requests WHERE id = :request"
)
TWIN_CERTIFICATE = (
    "INSERT INTO certificates (request_id, owner_id, authority_id, profile_version_id, serial,"
    " subject, fingerprint, certificate, not_before, not_after)"
    " SELECT (SELECT id FROM certificate_requests WHERE comment = 'twin'), owner_id,"
    " (SELECT id FROM certificate_authorities WHERE name = 'twin'), profile_version_id, serial,"
    " subject, sha256(fingerprint), certificate, not_before, not_after FROM certificates"
    " WHERE request_id = :request"
)


def _make_twin(write: Callable[..., Any], certificate: Certificate) -> None:
    write(TWIN, name=ISSUING)
    write(TWIN_RESPONDER, name=ISSUING)
    write(TWIN_REQUEST, request=certificate.request_id)
    write(TWIN_CERTIFICATE, request=certificate.request_id)


def _said_of(app: Flask, serial: str) -> tuple[list[str], list[bool]]:
    """What the published OCSP responses and CRLs say of a serial number.

    Returns:
        The status of each OCSP response for it, and for the last CRL of
        each CA with the issuing CA's key, whether it lists it.
    """
    with app.app_context():
        session = get_session()
        issuer = authorities.find(session, ISSUING)
        assert issuer is not None
        answers = list(
            session.scalars(
                text(
                    "SELECT r.status FROM ocsp_responses r JOIN certificates c"
                    " ON c.id = r.certificate_id WHERE c.serial = :serial"
                ),
                {"serial": serial},
            )
        )
        signer = x509.load_der_x509_certificate(issuer.certificate)
        listed = []
        same_key = select(CertificateAuthority).where(
            CertificateAuthority.public_key_sha256 == issuer.public_key_sha256
        )
        for ca in session.scalars(same_key):
            last = revocation.latest_crl(session, ca)
            if last is None:
                continue
            crl = x509.load_der_x509_crl(last.crl)
            assert crl.issuer == signer.subject
            assert crl.is_signature_valid(signer.public_key())  # type: ignore[arg-type]
            found = crl.get_revoked_certificate_by_serial_number(int(serial, 16))
            listed.append(found is not None)
        return answers, listed


def _root_crl(app: Flask) -> tuple[int, bool]:
    """The number of the root's last CRL, and whether it lists the issuing CA."""
    with app.app_context():
        session = get_session()
        root, issuing = authorities.find(session, ROOT), authorities.find(session, ISSUING)
        assert root is not None
        assert issuing is not None
        last = revocation.latest_crl(session, root)
        assert last is not None
        crl = x509.load_der_x509_crl(last.crl)
        signer = x509.load_der_x509_certificate(root.certificate)
        assert crl.is_signature_valid(signer.public_key())  # type: ignore[arg-type]
        listed = crl.get_revoked_certificate_by_serial_number(int(issuing.serial, 16))
        return last.number, listed is not None


def test_the_web_tier_cannot_have_a_revoked_certificate_said_good(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore, web: Engine
) -> None:
    """A2-H1, the whole attack, with the web tier's role."""
    certificate = _revoked_certificate(app)
    _publish(app, keys, ocsp_store)
    answers, listed = _said_of(app, certificate.serial)
    assert answers
    assert set(answers) == {"revoked"}
    assert listed == [True]
    taken: list[bool] = []
    _make_twin(
        lambda statement, **values: taken.append(_attempt(web, statement, **values)), certificate
    )
    assert taken == [False] * 4
    _publish(app, keys, ocsp_store)
    answers, listed = _said_of(app, certificate.serial)
    assert answers
    assert set(answers) == {"revoked"}
    assert all(listed)


def test_the_web_tier_cannot_bring_a_revoked_ca_back(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore, web: Engine
) -> None:
    """A2-H2, the whole attack, with the web tier's role."""
    revoke_ca(app, ISSUING, "ca_compromise")
    _publish(app, keys, ocsp_store)
    number, listed = _root_crl(app)
    assert listed
    assert not _attempt(
        web,
        "UPDATE certificate_authorities SET revoked_at = NULL, revocation_reason = NULL"
        " WHERE name = :name",
        name=ISSUING,
    )
    assert not _attempt(
        web,
        "DELETE FROM crls WHERE authority_id = (SELECT id FROM certificate_authorities"
        " WHERE name = :name)",
        name=ROOT,
    )
    assert not _attempt(web, "UPDATE crls SET entries = 0")
    _publish(app, keys, ocsp_store)
    after, still = _root_crl(app)
    assert still
    assert after >= number
    with app.app_context():
        issuing = authorities.find(get_session(), ISSUING)
        assert issuing is not None
        assert issuing.revoked_at is not None


def test_a_twin_past_the_database_lists_what_its_key_revoked(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore
) -> None:
    """The signers alone: under any CA of its key, the certificate stays revoked."""
    certificate = _revoked_certificate(app)
    _publish(app, keys, ocsp_store)
    _make_twin(lambda statement, **values: _past_the_guards(app, statement, **values), certificate)
    _publish(app, keys, ocsp_store)
    answers, listed = _said_of(app, certificate.serial)
    assert answers.count("revoked") == len(answers) == 4
    assert listed == [True, True]


@pytest.mark.parametrize(
    "forget",
    [
        # The CRLs gone, so that the next one starts again from number 1.
        "DELETE FROM crls WHERE authority_id = (SELECT id FROM certificate_authorities"
        " WHERE name = 'root-classical')",
        # The last one said to list nothing, so that its list is not read.
        "UPDATE crls SET entries = 0",
        # A later one, said to list nothing, that the root never signed.
        "INSERT INTO crls (authority_id, number, this_update, next_update, entries,"
        " entries_sha256, imported, crl, fingerprint) SELECT authority_id, number + 1,"
        " this_update, next_update, 0, entries_sha256, false, crl || '\\x00'::bytea,"
        " sha256(crl || '\\x00'::bytea) FROM crls"
        " WHERE authority_id = (SELECT id FROM certificate_authorities"
        " WHERE name = 'root-classical') ORDER BY number DESC LIMIT 1",
    ],
)
def test_a_signer_keeps_its_crls_whatever_the_database_says(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore, forget: str
) -> None:
    """The signers alone: the revocation of a CA outlives the database's record."""
    revoke_ca(app, ISSUING, "ca_compromise")
    _publish(app, keys, ocsp_store)
    number, listed = _root_crl(app)
    assert listed
    _past_the_guards(
        app,
        "UPDATE certificate_authorities SET revoked_at = NULL, revocation_reason = NULL"
        " WHERE name = :name",
        name=ISSUING,
    )
    _past_the_guards(app, forget)
    _publish(app, keys, ocsp_store)
    after, still = _root_crl(app)
    assert still
    assert after >= number


def _refusal(engine: Engine, statement: str, **values: Any) -> str:
    """Why the database refuses a statement; empty if it takes it."""
    try:
        with engine.begin() as connection:
            connection.execute(text(statement), values)
    except DBAPIError as exc:
        return str(exc.orig)
    return ""


def test_the_web_tier_adds_only_what_a_ceremony_signed(app: Flask, web: Engine) -> None:
    refused = [
        "INSERT INTO certificates SELECT * FROM certificates WHERE false",
        "DELETE FROM certificates WHERE false",
        "UPDATE crls SET number = number WHERE false",
        "DELETE FROM crls WHERE false",
        "INSERT INTO ocsp_responders SELECT * FROM ocsp_responders WHERE false",
        "UPDATE ocsp_responders SET serial = serial WHERE false",
        "DELETE FROM ocsp_responders WHERE false",
        "INSERT INTO ocsp_responses SELECT * FROM ocsp_responses WHERE false",
        "UPDATE ocsp_responses SET response = response, status = status WHERE false",
        "DELETE FROM ocsp_responses WHERE false",
    ]
    for statement in refused:
        assert "permission denied" in _refusal(web, statement), statement
    allowed = [
        "INSERT INTO crls SELECT * FROM crls WHERE false",
        "UPDATE ocsp_responses SET next_update = least(next_update, now()) WHERE false",
        "UPDATE certificate_authorities SET name = name WHERE false",
    ]
    for statement in allowed:
        assert _refusal(web, statement) == "", statement


def _owner(app: Flask) -> Engine:
    with app.app_context():
        return get_engine()


def test_a_revoked_ca_stays_revoked(app: Flask, keys: SignerStore) -> None:
    revoke_ca(app, ISSUING, "superseded")
    owner = _owner(app)
    for statement in (
        "UPDATE certificate_authorities SET revoked_at = NULL WHERE name = :name",
        "UPDATE certificate_authorities SET revoked_at = now() WHERE name = :name",
        "UPDATE certificate_authorities SET revocation_reason = NULL WHERE name = :name",
        "UPDATE certificate_authorities SET revoked_through_id = parent_id WHERE name = :name",
        "UPDATE certificate_authorities SET parent_id = NULL WHERE name = :name",
        "UPDATE certificate_authorities SET serial = 'abc' WHERE name = :name",
        "UPDATE certificate_authorities SET not_after = now() WHERE name = :name",
        "UPDATE certificate_authorities SET certificate = certificate || '\\x00'::bytea"
        " WHERE name = :name",
    ):
        assert "a revoked CA stays revoked" in _refusal(owner, statement, name=ISSUING), statement
    gone = "DELETE FROM certificate_authorities WHERE name = :name"
    assert "is kept" in _refusal(owner, gone, name=ISSUING)
    # A stronger reason, and another name, are still taken.
    for statement in (
        "UPDATE certificate_authorities SET revocation_reason = 'ca_compromise' WHERE name = :name",
        "UPDATE certificate_authorities SET name = 'issuing-old' WHERE name = :name",
    ):
        assert _refusal(owner, statement, name=ISSUING) == "", statement
    weaker = (
        "UPDATE certificate_authorities SET revocation_reason = 'superseded' WHERE name = :name"
    )
    assert "a revoked CA stays revoked" in _refusal(owner, weaker, name="issuing-old")


def test_a_ca_keeps_its_key_and_no_other_ca_takes_it(app: Flask) -> None:
    owner = _owner(app)
    statement = "UPDATE certificate_authorities SET public_key_sha256 = sha256(public_key_sha256)"
    assert "a CA keeps its key" in _refusal(owner, statement)
    assert "another CA has this key" in _refusal(owner, TWIN.replace(":name", f"'{ISSUING}'"))


def test_a_cas_last_crl_stays(app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore) -> None:
    _publish(app, keys, ocsp_store)
    owner = _owner(app)
    with app.app_context():
        root = authorities.find(get_session(), ROOT)
        assert root is not None
        root_id = root.id
    assert "never changed" in _refusal(owner, "UPDATE crls SET entries = entries")
    last = "DELETE FROM crls WHERE authority_id = :id"
    assert "last CRL is kept" in _refusal(owner, last, id=root_id)
    _past_the_guards(
        app,
        "INSERT INTO crls (authority_id, number, this_update, next_update, entries,"
        " entries_sha256, imported, crl, fingerprint) SELECT authority_id, number - 1,"
        " this_update, next_update, entries, entries_sha256, imported, crl, sha256(fingerprint)"
        " FROM crls WHERE authority_id = :id",
        id=root_id,
    )
    # The older one goes; the last one stays.
    older = (
        "DELETE FROM crls WHERE authority_id = :id"
        " AND number < (SELECT max(number) FROM crls WHERE authority_id = :id)"
    )
    assert _refusal(owner, older, id=root_id) == ""


def test_a_ca_removed_takes_its_crls_along(app: Flask, keys: SignerStore) -> None:
    _past_the_guards(
        app,
        "INSERT INTO certificate_authorities (name, parent_id, certificate, fingerprint,"
        " public_key_sha256, subject, serial, algorithm, path_length, not_before, not_after)"
        " SELECT 'gone', NULL, certificate, sha256(fingerprint), sha256(public_key_sha256),"
        " subject, serial, algorithm, path_length, not_before, not_after"
        " FROM certificate_authorities WHERE name = :name",
        name=ROOT,
    )
    _past_the_guards(
        app,
        "INSERT INTO crls (authority_id, number, this_update, next_update, entries,"
        " entries_sha256, imported, crl, fingerprint) SELECT id, 1, now(), now(), 0, '', true,"
        " '', sha256(name::bytea) FROM certificate_authorities WHERE name = 'gone'",
    )
    owner = _owner(app)
    assert _refusal(owner, "DELETE FROM certificate_authorities WHERE name = 'gone'") == ""


def _failures(app: Flask, action: str) -> list[str]:
    from aineca.models.audit import AuditEntry

    with app.app_context():
        query = select(AuditEntry.details).where(
            AuditEntry.action == action, AuditEntry.outcome == "failed"
        )
        return [details["reason"] for details in get_session().scalars(query)]


def test_a_signer_signs_no_crl_over_a_memory_it_cannot_trust(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore, tmp_path: Path
) -> None:
    _publish(app, keys, ocsp_store)
    number, _listed = _root_crl(app)
    (kept,) = [path for path in tmp_path.glob("crl-*.der") if _root_crl_file(app, path)]
    kept.write_bytes(b"not a CRL")
    revoke_ca(app, ISSUING, "ca_compromise")
    _publish(app, keys, ocsp_store)
    assert _root_crl(app) == (number, False)
    assert any("cannot be read" in reason for reason in _failures(app, "crl.sign"))


def _root_crl_file(app: Flask, path: Path) -> bool:
    with app.app_context():
        root = authorities.find(get_session(), ROOT)
        assert root is not None
        return (
            x509.load_der_x509_crl(path.read_bytes()).issuer
            == x509.load_der_x509_certificate(root.certificate).subject
        )


def test_what_a_signer_lists_again_goes_to_the_audit_log(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore
) -> None:
    from aineca.models.audit import AuditEntry

    revoke_ca(app, ISSUING, "ca_compromise")
    _publish(app, keys, ocsp_store)
    _past_the_guards(
        app,
        "UPDATE certificate_authorities SET revoked_at = NULL, revocation_reason = NULL"
        " WHERE name = :name",
        name=ISSUING,
    )
    _past_the_guards(
        app,
        "DELETE FROM crls WHERE authority_id = (SELECT id FROM certificate_authorities"
        " WHERE name = :name)",
        name=ROOT,
    )
    _publish(app, keys, ocsp_store)
    with app.app_context():
        issuing = authorities.find(get_session(), ISSUING)
        assert issuing is not None
        signed = list(
            get_session().scalars(
                select(AuditEntry.details)
                .where(AuditEntry.action == "crl.sign", AuditEntry.outcome == "done")
                .order_by(AuditEntry.seq)
            )
        )
    assert {"restored": [issuing.serial]}.items() <= signed[-1].items()
