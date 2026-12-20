# SPDX-License-Identifier: GPL-3.0-or-later
"""CRLs, OCSP responses, revoked CAs and the subscribers' revocation requests."""

from __future__ import annotations

import base64
import datetime
import hashlib
import io
import time
import urllib.parse
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID
from flask import Flask, render_template
from flask.testing import FlaskClient
from sqlalchemy import delete, select, text, update
from sqlalchemy.engine import make_url

from aineca import audit, authorities, dual, registration, revocation
from aineca.audit.chain import now, verify_signature
from aineca.auth import accounts
from aineca.db import get_engine, get_session
from aineca.jobs import names
from aineca.keystore import KeyAlgorithm, KeyStoreError
from aineca.keystore.software import Argon2Parameters, SoftwareKeyStore
from aineca.models.auth import ClientCertificate
from aineca.models.ra import Certificate, RevocationRequest, SignerKey
from aineca.models.status import CRL, OCSPResponder, OCSPResponse
from aineca.profiles import ProfileError
from aineca.signer import certificates as certs
from aineca.signer import publication, service, status
from tests.conftest import (
    FakeTlsSocket,
    api_headers,
    counted_statements,
    done_code,
    fingerprint_of,
    make_app,
    role_for,
    sign_in,
)
from tests.dual import ca_administrator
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
CSR = make_csr("www.example.org", ["www.example.org"])
BASE = "http://pki.example.org"
DAY = datetime.timedelta(days=1)


def _now() -> datetime.datetime:
    """The time when a test asks, to the second."""
    return datetime.datetime.now(datetime.UTC).replace(microsecond=0)


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SignerStore]:
    with signer_store(tmp_path_factory.mktemp("signer") / "store") as made:
        yield made


@pytest.fixture(scope="module")
def ocsp_store(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SoftwareKeyStore]:
    """The OCSP key store: one key per hierarchy, and an older one."""
    directory = tmp_path_factory.mktemp("ocsp") / "store"
    kdf = Argon2Parameters(iterations=3, memory_kib=65536, lanes=1)
    SoftwareKeyStore.create("ocsp", directory, SECRET, kdf=kdf)
    store = SoftwareKeyStore("ocsp", directory)
    with store.session(SECRET):
        store.generate_key("ocsp-2025", KeyAlgorithm.EC_P384)
        store.generate_key("ocsp-2026", KeyAlgorithm.EC_P384)
        store.generate_key("ocsp-2026-pqc", KeyAlgorithm.ML_DSA_65)
        yield store


@pytest.fixture
def app(db_app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore) -> Iterator[Flask]:
    db_app.config.update(
        VALIDATION_URL=BASE,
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


def _client(app: Flask, username: str, *roles: str) -> FlaskClient:
    app.config["WTF_CSRF_ENABLED"] = False
    client = app.test_client()
    sign_in(app, client, username, roles)
    return client


def _publish(app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore) -> None:
    """Both signers do what is due."""
    publish(app, keys.store)  # type: ignore[arg-type]
    publish(app, ocsp_store)
    service.attach(keys.store)


def _issue(app: Flask, key: Any = None) -> Certificate:
    csr = CSR if key is None else make_csr("www.example.org", ["www.example.org"], key=key)
    number = file_request(app, "sam", csr)
    assert approve(app, number, "rita")
    run_signer(app)
    return certificate_of(app, number)


def _revoke(app: Flask, number: int, reason: str = "key_compromise") -> None:
    with app.app_context():
        session = get_session()
        certificate = session.get(Certificate, number)
        assert certificate is not None
        registration.revoke(session, certificate, actor="rita", reason=reason)
        session.commit()
        revocation.announce(session, certificate.authority)


def _crl(app: Flask, name: str = "issuing-classical") -> x509.CertificateRevocationList:
    response = app.test_client().get(f"/pki/crl/{name}.crl")
    assert response.status_code == 200
    assert response.mimetype == "application/pkix-crl"
    return x509.load_der_x509_crl(response.data)


def _number(crl: x509.CertificateRevocationList) -> int:
    return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number


def _question(row: Certificate, issuer: x509.Certificate, algorithm: Any = None) -> bytes:
    certificate = x509.load_der_x509_certificate(row.certificate)
    builder = ocsp.OCSPRequestBuilder().add_certificate(
        certificate, issuer, algorithm or revocation.HASHES["sha1"]
    )
    return builder.build().public_bytes(Encoding.DER)


def _ask(app: Flask, question: bytes) -> ocsp.OCSPResponse:
    response = app.test_client().post(
        "/pki/ocsp", data=question, content_type="application/ocsp-request"
    )
    assert response.status_code == 200
    assert response.mimetype == "application/ocsp-response"
    return ocsp.load_der_ocsp_response(response.data)


def _actions(app: Flask, *wanted: str) -> list[tuple[str, str]]:
    with app.app_context():
        entries = audit.list_entries(get_session(), audit.EntryFilter(), 500)
        return [(e.action, e.outcome) for e in reversed(entries) if e.action in wanted]


def _offline(app: Flask, name: str) -> None:
    """No signer says any more that it holds this CA's key."""
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, name)
        assert ca is not None
        session.execute(
            delete(SignerKey).where(SignerKey.public_key_sha256 == ca.public_key_sha256)
        )
        session.commit()


# CRLs -----------------------------------------------------------------------------------


def test_signers_publish_crls_by_themselves(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore
) -> None:
    assert app.test_client().get("/pki/crl/issuing-classical.crl").status_code == 404
    publish(app, keys.store)  # type: ignore[arg-type]
    for hierarchy, found in keys.hierarchies.items():
        crl = _crl(app, f"issuing-{hierarchy}")
        assert crl.is_signature_valid(found.issuing.public_key())  # type: ignore[arg-type]
        assert crl.issuer == found.issuing.subject
        assert (len(crl), _number(crl)) == (0, 1)
        assert crl.next_update_utc == crl.last_update_utc + 7 * DAY  # type: ignore[operator]
        assert _crl(app, f"root-{hierarchy}").is_signature_valid(
            found.root.public_key()  # type: ignore[arg-type]
        )
    # Nothing changed: nothing is signed again.
    publish(app, keys.store)  # type: ignore[arg-type]
    assert _number(_crl(app)) == 1
    assert _actions(app, "crl.sign") == [("crl.sign", "done")] * 4


def test_a_revocation_is_in_the_next_crl(app: Flask, keys: SignerStore) -> None:
    publish(app, keys.store)  # type: ignore[arg-type]
    first, second = _issue(app), _issue(app, ec.generate_private_key(ec.SECP384R1()))
    _revoke(app, first.id)
    _revoke(app, second.id, "unspecified")
    publish(app, keys.store, plan=False)  # type: ignore[arg-type]
    crl = _crl(app)
    assert _number(crl) == 2  # both at once: the second job had nothing to do
    listed = crl.get_revoked_certificate_by_serial_number(int(first.serial, 16))
    assert listed is not None
    reason = listed.extensions.get_extension_for_class(x509.CRLReason).value.reason
    assert reason is x509.ReasonFlags.key_compromise
    listed = crl.get_revoked_certificate_by_serial_number(int(second.serial, 16))
    assert listed is not None
    assert not list(listed.extensions)
    assert len(_crl(app, "issuing-ml-dsa")) == 0


def test_a_crl_is_renewed_every_day(app: Flask, keys: SignerStore) -> None:
    publish(app, keys.store)  # type: ignore[arg-type]
    with app.app_context(), get_engine().begin() as connection:
        # A CRL, numbered 0, that expired a month ago.
        connection.execute(
            text(
                "INSERT INTO crls (authority_id, number, this_update, next_update, entries, "
                "entries_sha256, imported, crl, fingerprint) SELECT authority_id, 0, "
                "this_update - interval '40 days', next_update - interval '40 days', entries, "
                "entries_sha256, imported, crl, fingerprint FROM crls WHERE number = 1"
            )
        )
        # A day later: the CRL is as it was, older.
        connection.execute(text("ALTER TABLE crls DISABLE TRIGGER aineca_crl_guard"))
        connection.execute(
            text("UPDATE crls SET this_update = this_update - interval '1 day' WHERE number = 1")
        )
        connection.execute(text("ALTER TABLE crls ENABLE TRIGGER aineca_crl_guard"))
    publish(app, keys.store)  # type: ignore[arg-type]
    assert _number(_crl(app)) == 2
    with app.app_context():
        numbers = set(get_session().scalars(select(CRL.number)))
    assert numbers == {1, 2}  # the CRL that expired a month ago is gone


def test_an_expired_certificate_leaves_the_crl(app: Flask, keys: SignerStore) -> None:
    row = _issue(app)
    _revoke(app, row.id)
    publish(app, keys.store)  # type: ignore[arg-type]
    assert len(_crl(app)) == 1
    for days, listed in ((2, 1), (8, 0)):
        with app.app_context(), get_engine().begin() as connection:
            connection.execute(text("ALTER TABLE certificates DISABLE TRIGGER certificates_guard"))
            connection.execute(
                text("UPDATE certificates SET not_after = :end"), {"end": _now() - days * DAY}
            )
        publish(app, keys.store)  # type: ignore[arg-type]
        assert len(_crl(app)) == listed


def test_a_crl_job_cannot_be_misused(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore
) -> None:
    """A signer that does not hold the CA's key refuses, and says so in the log."""
    service.attach(ocsp_store)
    with app.app_context():
        assert publication.publish_crl(999) is None
        ca = authorities.find(get_session(), "issuing-classical")
        assert ca is not None
        with pytest.raises(publication.PublicationError, match="does not hold the key"):
            publication.publish_crl(ca.id)
        with pytest.raises(publication.PublicationError, match="OCSP keys only"):
            publication.certify_ocsp_key(ca.id)
        service.attach(keys.store)
        with pytest.raises(publication.PublicationError, match="not the OCSP key store"):
            publication.sign_ocsp_responses(ca.id)
    assert _actions(app, "crl.sign") == [("crl.sign", "failed")]


# What certificates say -------------------------------------------------------------------


def test_certificates_say_where_to_check_them(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore
) -> None:
    def access(row: Certificate) -> dict[Any, str]:
        certificate = x509.load_der_x509_certificate(row.certificate)
        place = certificate.extensions.get_extension_for_class(x509.CRLDistributionPoints).value[0]
        assert place.full_name is not None
        assert place.full_name[0].value == f"{BASE}/pki/crl/issuing-classical.crl"
        found = certificate.extensions.get_extension_for_class(x509.AuthorityInformationAccess)
        return {d.access_method: d.access_location.value for d in found.value}

    issuer = {AuthorityInformationAccessOID.CA_ISSUERS: f"{BASE}/pki/ca/issuing-classical.crt"}
    assert access(_issue(app)) == issuer
    # Once the OCSP key has a certificate of the CA.
    _publish(app, keys, ocsp_store)
    row = _issue(app)
    assert access(row) == {**issuer, AuthorityInformationAccessOID.OCSP: f"{BASE}/pki/ocsp"}
    response = app.test_client().get("/pki/ca/issuing-classical.crt")
    ca = x509.load_der_x509_certificate(response.data)
    x509.load_der_x509_certificate(row.certificate).verify_directly_issued_by(ca)

    app.config["VALIDATION_URL"] = ""
    certificate = x509.load_der_x509_certificate(_issue(app).certificate)
    with pytest.raises(x509.ExtensionNotFound):
        certificate.extensions.get_extension_for_class(x509.CRLDistributionPoints)


def test_the_revocation_text_says_what_the_certificate_names(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore
) -> None:
    rita = _client(app, "rita", "ra")

    def said(number: int) -> str:
        return rita.get(f"/ra/certificates/{number}").get_data(as_text=True)

    app.config["VALIDATION_URL"] = ""
    bare = _issue(app).id
    assert "names no place where its revocation is published" in said(bare)
    assert "(CRL and OCSP)" not in said(bare)
    app.config["VALIDATION_URL"] = BASE
    crl_only = _issue(app).id
    assert "published within minutes in the CRL" in said(crl_only)
    _publish(app, keys, ocsp_store)
    both = _issue(app).id
    assert "(CRL and OCSP)" in said(both)
    # What is set later is not in the certificates issued before.
    assert "names no place where its revocation is published" in said(bare)
    _revoke(app, bare, "superseded")
    sam = _client(app, "sam", "subscriber")
    page = sam.get(f"/my/certificates/{bare}").get_data(as_text=True)
    assert "names no place where its revocation is published" in page
    assert "AINECA publishes it" not in page
    # A signer away for an hour makes the CRL when it is back.
    with app.app_context():
        session = get_session()
        session.execute(update(SignerKey).values(registered=_now() - datetime.timedelta(hours=1)))
        session.commit()
    assert "(CRL and OCSP)" in said(both)
    # No signer any more: the CRL comes from a ceremony.
    _offline(app, "issuing-classical")
    assert "through OCSP, and in the CRL when the next one is made in a ceremony" in said(both)
    assert "only when the next one is made in a ceremony" in said(crl_only)
    _revoke(app, crl_only, "superseded")
    page = sam.get(f"/my/certificates/{crl_only}").get_data(as_text=True)
    assert "Its revocation reaches the CRL when the next one is made" in page


def test_every_revocation_text_can_be_shown(app: Flask) -> None:
    expected = {
        revocation.Reach("soon", True): "(CRL and OCSP)",
        revocation.Reach("soon", False): "within minutes in the CRL",
        revocation.Reach("ceremony", True): "through OCSP, and in the CRL when",
        revocation.Reach("", True): "within minutes through OCSP, but",
        revocation.Reach("ceremony", False): "reaches the CRL only when",
        revocation.Reach("", False): "names no place",
    }
    with app.test_request_context():
        for reach, words in expected.items():
            assert words in render_template("registration/_reach.html", reach=reach), reach


def test_public_files_are_cached_and_need_no_account(app: Flask, keys: SignerStore) -> None:
    publish(app, keys.store)  # type: ignore[arg-type]
    client = app.test_client()
    response = client.get("/pki/crl/issuing-classical.crl")
    assert response.cache_control.public
    assert response.cache_control.max_age == 3600
    assert "Set-Cookie" not in response.headers
    etag = response.headers["ETag"]
    again = client.get("/pki/crl/issuing-classical.crl", headers={"If-None-Match": etag})
    assert again.status_code == 304
    for path in ("/pki/crl/nope.crl", "/pki/ca/nope.crt"):
        assert client.get(path).status_code == 404
    page = client.get("/authorities/").get_data(as_text=True)
    assert "/pki/crl/issuing-classical.crl" in page


# OCSP -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "algorithm", [revocation.HASHES["sha1"], hashes.SHA256()], ids=lambda a: a.name
)
def test_ocsp_answers(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore, algorithm: hashes.HashAlgorithm
) -> None:
    issuer = keys.hierarchies["classical"].issuing
    publish(app, keys.store)  # type: ignore[arg-type]
    row = _issue(app)  # its signer tells the OCSP signer
    publish(app, ocsp_store, plan=False)
    question = _question(row, issuer, algorithm)
    answer = _ask(app, question)
    assert answer.certificate_status is ocsp.OCSPCertStatus.GOOD
    assert answer.serial_number == int(row.serial, 16)
    assert answer.hash_algorithm.name == algorithm.name
    assert answer.next_update_utc == answer.this_update_utc + DAY

    # As a relying party: the responder's certificate, then the signature.
    responder = answer.certificates[0]
    responder.verify_directly_issued_by(issuer)
    extensions = responder.extensions
    usage = extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(usage) == [ExtendedKeyUsageOID.OCSP_SIGNING]
    assert extensions.get_extension_for_class(x509.OCSPNoCheck)
    assert responder.not_valid_after_utc - responder.not_valid_before_utc == 30 * DAY
    public = responder.public_key()
    assert isinstance(public, ec.EllipticCurvePublicKey)
    spki = public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    newest = next(k for k in ocsp_store.list_keys() if k.label == "ocsp-2026")
    assert spki == ocsp_store.public_key(newest)
    assert (
        answer.responder_key_hash
        == hashlib.sha1(
            public.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint),
            usedforsecurity=False,
        ).digest()
    )
    public.verify(answer.signature, answer.tbs_response_bytes, ec.ECDSA(hashes.SHA384()))

    service.attach(keys.store)
    _revoke(app, row.id)
    # Never "good" once revoked, even before the new answer is signed.
    assert _ask(app, question).response_status is ocsp.OCSPResponseStatus.TRY_LATER
    publish(app, ocsp_store, plan=False)
    answer = _ask(app, question)
    assert answer.certificate_status is ocsp.OCSPCertStatus.REVOKED
    assert answer.revocation_reason is x509.ReasonFlags.key_compromise


def test_an_ocsp_answer_takes_one_query(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore
) -> None:
    issuer = keys.hierarchies["classical"].issuing
    publish(app, keys.store)  # type: ignore[arg-type]
    row = _issue(app)
    publish(app, ocsp_store, plan=False)
    question = _question(row, issuer)
    with app.app_context():
        session = get_session()
        with counted_statements(app) as seen:
            found = revocation.answer(session, question)
    assert ocsp.load_der_ocsp_response(found.body).certificate_status is ocsp.OCSPCertStatus.GOOD
    assert len(seen) == 1, seen


def test_a_crl_is_read_once(app: Flask, keys: SignerStore, monkeypatch: pytest.MonkeyPatch) -> None:
    publish(app, keys.store)  # type: ignore[arg-type]
    _revoke(app, _issue(app).id)
    publish(app, keys.store)  # type: ignore[arg-type]
    monkeypatch.setattr(revocation, "_LISTED_IN", type(revocation._LISTED_IN)())
    read = []
    real = revocation.read_entries

    def counted(crl: x509.CertificateRevocationList) -> list[revocation.Entry]:
        read.append(crl)
        return real(crl)

    monkeypatch.setattr(revocation, "read_entries", counted)
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        for _ in range(3):
            assert revocation.publication(session, ca).crl is not None
            assert revocation.entries(session, ca, revocation.latest_crl(session, ca))
    assert len(read) == 1


def test_a_failure_that_lasts_is_recorded_once_a_day(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    service.attach(ocsp_store)
    with app.app_context():
        ca = authorities.find(get_session(), "issuing-classical")
        assert ca is not None
        for _ in range(3):
            with pytest.raises(publication.PublicationError):
                publication.publish_crl(ca.id)
        assert _actions(app, "crl.sign") == [("crl.sign", "failed")]
        later = now() + publication.FAILURE_REMINDER
        monkeypatch.setattr(publication, "now", lambda: later)
        with pytest.raises(publication.PublicationError):
            publication.publish_crl(ca.id)
    assert _actions(app, "crl.sign") == [("crl.sign", "failed")] * 2


def test_a_new_reason_or_a_success_records_the_next_failure(
    app: Flask, keys: SignerStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    publish(app, keys.store)  # type: ignore[arg-type]
    before = len(_actions(app, "crl.sign"))
    reasons = iter(["token gone", "token gone", "token locked", None, "token locked"])
    real = status.make_crl

    def make(*args: Any, **kwargs: Any) -> x509.CertificateRevocationList:
        reason = next(reasons)
        if reason is not None:
            raise KeyStoreError(reason)
        return real(*args, **kwargs)

    monkeypatch.setattr(status, "make_crl", make)
    monkeypatch.setattr(revocation, "outdated", lambda *_args: True)
    service.attach(keys.store)
    with app.app_context():
        ca = authorities.find(get_session(), "issuing-classical")
        assert ca is not None
        for fails in (True, True, True, False, True):
            if fails:
                with pytest.raises(publication.PublicationError):
                    publication.publish_crl(ca.id)
            else:
                assert publication.publish_crl(ca.id)
    assert _actions(app, "crl.sign")[before:] == [
        ("crl.sign", "failed"),
        ("crl.sign", "failed"),
        ("crl.sign", "done"),
        ("crl.sign", "failed"),
    ]


def test_responses_signed_before_a_failure_are_always_recorded(
    app: Flask, keys: SignerStore
) -> None:
    service.attach(keys.store)
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        for signed in (0, 0, 200, 200):
            publication._failed(
                session,
                keys.store,
                ca,
                action="ocsp.sign",
                error=KeyStoreError("token gone"),
                details={"responses": signed},
            )
    assert _actions(app, "ocsp.sign") == [("ocsp.sign", "failed")] * 3


def test_ocsp_answers_for_post_quantum_certificates(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore
) -> None:
    from cryptography.hazmat.primitives.asymmetric import mldsa

    publish(app, keys.store)  # type: ignore[arg-type]
    row = _issue(app, mldsa.MLDSA65PrivateKey.generate())
    publish(app, ocsp_store)
    issuer = keys.hierarchies["ml-dsa"].issuing
    answer = _ask(app, _question(row, issuer))
    assert answer.certificate_status is ocsp.OCSPCertStatus.GOOD
    responder = answer.certificates[0]
    responder.verify_directly_issued_by(issuer)
    spki = responder.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    assert verify_signature(spki, "ml-dsa", answer.tbs_response_bytes, answer.signature)


def test_ocsp_over_get(app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore) -> None:
    publish(app, keys.store)  # type: ignore[arg-type]
    row = _issue(app)
    publish(app, ocsp_store)
    question = _question(row, keys.hierarchies["classical"].issuing)
    encoded = base64.b64encode(question).decode()
    client = app.test_client()
    for path in (encoded, urllib.parse.quote(encoded, safe="")):
        response = client.get(f"/pki/ocsp/{path}")
        assert response.status_code == 200
        answer = ocsp.load_der_ocsp_response(response.data)
        assert answer.certificate_status is ocsp.OCSPCertStatus.GOOD
        assert response.cache_control.max_age == 3600
        assert "ETag" in response.headers
    # Base64 with "//" is not redirected to another address.
    response = client.get("/pki/ocsp/MA//AA==")
    assert response.status_code == 200
    assert (
        ocsp.load_der_ocsp_response(response.data).response_status
        is ocsp.OCSPResponseStatus.MALFORMED_REQUEST
    )


def test_ocsp_refusals(app: Flask, keys: SignerStore) -> None:
    row, issuer = _issue(app), keys.hierarchies["classical"].issuing
    statuses = ocsp.OCSPResponseStatus
    # Known, but no answer was signed yet.
    assert _ask(app, _question(row, issuer)).response_status is statuses.TRY_LATER
    other = keys.hierarchies["ml-dsa"].issuing
    assert _ask(app, _question(row, other)).response_status is statuses.UNAUTHORIZED
    unknown = (
        ocsp.OCSPRequestBuilder().add_certificate(issuer, issuer, revocation.HASHES["sha1"]).build()
    )
    question = unknown.public_bytes(Encoding.DER)
    assert _ask(app, question).response_status is statuses.UNAUTHORIZED
    assert _ask(app, _question(row, issuer, hashes.SHA512())).response_status is (
        statuses.UNAUTHORIZED
    )
    assert _ask(app, b"not DER").response_status is statuses.MALFORMED_REQUEST
    client = app.test_client()
    assert client.post("/pki/ocsp", data=b"x", content_type="text/plain").status_code == 415
    big = b"0" * (revocation.MAX_REQUEST + 1)
    response = client.post("/pki/ocsp", data=big, content_type="application/ocsp-request")
    assert response.status_code == 413


def test_ocsp_answers_are_renewed(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore
) -> None:
    publish(app, keys.store)  # type: ignore[arg-type]
    row = _issue(app)
    publish(app, ocsp_store)
    question = _question(row, keys.hierarchies["classical"].issuing)

    def age(hours: int) -> None:
        with app.app_context(), get_engine().begin() as connection:
            connection.execute(
                text("UPDATE ocsp_responses SET next_update = :end"),
                {"end": datetime.datetime.now(datetime.UTC) + datetime.timedelta(hours=hours)},
            )

    def ends() -> set[datetime.datetime]:
        with app.app_context():
            return set(get_session().scalars(select(OCSPResponse.next_update)))

    age(13)
    kept = ends()
    publish(app, ocsp_store)
    assert ends() == kept
    age(11)
    publish(app, ocsp_store)
    assert min(ends()) > max(kept)
    # An answer that is too old is not sent.
    age(-1)
    assert _ask(app, question).response_status is ocsp.OCSPResponseStatus.TRY_LATER
    assert _actions(app, "ocsp.sign")


def test_the_ocsp_certificate_is_renewed(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore
) -> None:
    def count() -> int:
        with app.app_context():
            ca = authorities.find(get_session(), "issuing-classical")
            assert ca is not None
            query = select(OCSPResponder.id).where(OCSPResponder.authority_id == ca.id)
            return len(list(get_session().scalars(query)))

    for _time in range(2):
        publish(app, keys.store)  # type: ignore[arg-type]
        assert count() == 1
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text("UPDATE ocsp_responders SET not_after = now() + interval '14 days'")
        )
    publish(app, keys.store)  # type: ignore[arg-type]
    assert count() == 2
    assert _actions(app, "ocsp.certify") == [("ocsp.certify", "done")] * 4


def test_a_new_ocsp_key_waits_for_its_signer_to_restart(
    app: Flask, keys: SignerStore, tmp_path: Path
) -> None:
    """Meanwhile the former key goes on."""
    kdf = Argon2Parameters(iterations=3, memory_kib=65536, lanes=1)
    SoftwareKeyStore.create("ocsp", tmp_path / "ocsp", SECRET, kdf=kdf)
    app.config["KEYSTORES"] = {"ocsp": {"backend": "software", "directory": str(tmp_path / "ocsp")}}
    running, other = (SoftwareKeyStore("ocsp", tmp_path / "ocsp") for _ in range(2))
    with other.session(SECRET):
        other.generate_key("ocsp-1", KeyAlgorithm.EC_P384)
    issuer = keys.hierarchies["classical"].issuing
    with running.session(SECRET):
        publish(app, keys.store)  # type: ignore[arg-type]
        with other.session(SECRET):
            other.generate_key("ocsp-2", KeyAlgorithm.EC_P384)
        publish(app, keys.store)  # type: ignore[arg-type]
        row = _issue(app)
        publish(app, running)
        old = _ask(app, _question(row, issuer))
        assert old.certificate_status is ocsp.OCSPCertStatus.GOOD
    with running.session(SECRET), app.app_context():
        get_session().execute(delete(OCSPResponse))
        get_session().commit()
        publish(app, running)
        new = _ask(app, _question(row, issuer))
    assert new.responder_key_hash != old.responder_key_hash


def test_responses_stop_at_the_time_budget_and_come_back(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Out of time, the job stops signing and queues itself again."""
    _publish(app, keys, ocsp_store)
    _issue(app)
    asked: list[tuple[str, str, int]] = []
    monkeypatch.setattr(publication, "_BUDGET", -1)
    monkeypatch.setattr(revocation, "ask", lambda *a: asked.append(a) or True)
    service.attach(ocsp_store)
    with app.app_context():
        session = get_session()
        session.execute(delete(OCSPResponse))
        session.commit()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        assert publication.sign_ocsp_responses(ca.id) == {"responses": 0}
    service.attach(keys.store)
    assert asked == [("ocsp", names.OCSP_JOB, ca.id)]


def test_only_keys_of_the_ocsp_store_are_certified(app: Flask, keys: SignerStore) -> None:
    """Whoever writes to the database cannot have a key of theirs certified."""
    intruder = ec.generate_private_key(ec.SECP384R1()).public_key()
    spki = intruder.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    with app.app_context():
        session = get_session()
        digest = hashlib.sha256(spki).digest()
        session.add(SignerKey(public_key_sha256=digest, key_store="ocsp", key_id="0" * 32))
        session.commit()
    publish(app, keys.store)  # type: ignore[arg-type]
    with app.app_context():
        certified = set(get_session().scalars(select(OCSPResponder.public_key_sha256)))
    assert len(certified) == 2
    assert digest not in certified


def test_a_wrong_ocsp_store_stops_nothing_else(
    app: Flask, keys: SignerStore, caplog: pytest.LogCaptureFixture
) -> None:
    app.config["KEYSTORES"] = {}
    publish(app, keys.store)  # type: ignore[arg-type]
    assert "no [keystores.ocsp] table" in caplog.text
    assert _number(_crl(app)) == 1
    with app.app_context():
        assert not list(get_session().scalars(select(OCSPResponder)))


def test_a_ca_key_never_signs_ocsp_responses(keys: SignerStore) -> None:
    issuer = keys.hierarchies["classical"].issuing
    key = next(k for k in keys.store.list_keys() if k.label == "issuing classical")
    with pytest.raises(certs.CertificateError, match="does not sign"):
        status.certify_responder(
            keys.store,
            key,
            issuer,
            keys.store.public_key(key),
            not_before=_now(),
            not_after=_now() + DAY,
        )


# Rights ---------------------------------------------------------------------------------


def test_the_signer_role_may_publish(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore, database_url: str
) -> None:
    """With only what ``db grant-signer`` gives."""
    _issue(app)
    role = role_for(database_url, "aineca_test_publisher")
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text(f'DROP ROLE IF EXISTS "{role}"'))
        connection.execute(text(f'CREATE ROLE "{role}" LOGIN'))
    try:
        assert app.test_cli_runner().invoke(args=["db", "grant-signer", role]).exit_code == 0
        url = make_url(database_url).update_query_dict({"options": f"-c role={role}"})
        signer = make_app(
            DATABASE_URL=url.render_as_string(hide_password=False),
            REDIS_URL=app.config["REDIS_URL"],
            AUDIT_SYSLOG="off",
            OCSP_KEYSTORE="ocsp",
            KEYSTORES=app.config["KEYSTORES"],
        )
        _publish(signer, keys, ocsp_store)
        assert _number(_crl(app)) == 1
        with app.app_context():
            assert len(list(get_session().scalars(select(OCSPResponse)))) == 2
    finally:
        with app.app_context(), get_engine().begin() as connection:
            connection.execute(text(f'DROP OWNED BY "{role}"'))
            connection.execute(text(f'DROP ROLE "{role}"'))


# CAs ------------------------------------------------------------------------------------


def _root_crl(
    keys: SignerStore,
    *serials: int,
    number: int = 1,
    start: datetime.datetime | None = None,
    days: int = 9,
) -> bytes:
    moment = _now()
    start = start or moment
    key = next(k for k in keys.store.list_keys() if k.label == "root classical")
    crl = status.make_crl(
        keys.store,
        key,
        keys.hierarchies["classical"].root,
        [revocation.Entry(serial, moment, "ca_compromise") for serial in serials],
        number=number,
        this_update=start,
        next_update=start + days * DAY,
    )
    return crl.public_bytes(Encoding.PEM)


def _import(app: Flask, data: bytes, name: str = "root-classical") -> None:
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, name)
        assert ca is not None
        revocation.import_crl(session, ca, actor="cora", data=data)
        session.commit()


def test_the_crl_of_an_offline_root(app: Flask, keys: SignerStore) -> None:
    issuing = keys.hierarchies["classical"].issuing.serial_number

    def refused(data: bytes, name: str = "root-classical") -> str:
        with pytest.raises(revocation.RevocationError) as caught:
            _import(app, data, name)
        return caught.value.code

    assert refused(_root_crl(keys)) == "served"
    _offline(app, "root-classical")
    _offline(app, "root-ml-dsa")
    assert refused(b"nothing") == "unreadable"
    assert refused(_root_crl(keys), "root-ml-dsa") == "other-issuer"
    assert refused(_root_crl(keys, start=_now() - 20 * DAY)) == "expired"
    assert refused(_root_crl(keys, start=_now() + DAY)) == "future"
    forged = bytearray(x509.load_pem_x509_crl(_root_crl(keys)).public_bytes(Encoding.DER))
    forged[-1] ^= 1
    assert refused(bytes(forged)) == "signature"

    _import(app, _root_crl(keys, 77))
    assert refused(_root_crl(keys, 77)) == "older"
    # A revocation is for good, even of a certificate that AINECA does not know.
    assert refused(_root_crl(keys, issuing, number=2)) == "missing"
    number = file_request(app, "sam", CSR)  # before its CA is revoked
    _import(app, _root_crl(keys, 77, issuing, number=2))
    assert _number(_crl(app, "root-classical")) == 2
    with app.app_context():
        ca = authorities.find(get_session(), "issuing-classical")
        assert ca is not None
        assert ca.distrusted
        assert ca.revocation_reason == "ca_compromise"
        assert "issuing-classical" not in {c.name for c in authorities.issuing(get_session())}
    with pytest.raises(registration.RegistrationError, match="is revoked"):
        approve(app, number, "rita")
    with pytest.raises(ProfileError) as filed:
        file_request(app, "sam", CSR)
    assert [p.code for p in filed.value.problems] == ["ca-revoked"]
    assert _actions(app, "crl.import") == [("crl.import", "done")] * 2

    # It stays known as revoked: neither forgotten, nor back as a new one.
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        with pytest.raises(authorities.AuthorityError) as caught:
            authorities.remove(session, ca, actor="carole")
        assert caught.value.code == "kept"


def test_a_ca_that_its_issuer_revoked_is_not_imported(app: Flask, keys: SignerStore) -> None:
    root = keys.hierarchies["classical"].root
    root_key = next(k for k in keys.store.list_keys() if k.label == "root classical")
    label = f"late {_now().timestamp()}"
    key = keys.store.generate_key(label, KeyAlgorithm.EC_P384)
    request = certs.create_request(keys.store, key, certs.parse_subject("CN=Late CA"))
    late = certs.sign_subordinate(keys.store, root_key, root, request, 5)
    _offline(app, "root-classical")
    _import(app, _root_crl(keys, late.serial_number))
    pem = late.public_bytes(Encoding.PEM)
    with app.app_context(), pytest.raises(authorities.AuthorityError) as caught:
        authorities.import_certificate(
            get_session(), actor="cora", name="late", data=pem, expected_sha256=fingerprint_of(pem)
        )
    assert caught.value.code == "revoked"


def test_a_revoked_ca_signs_nothing_already_approved(app: Flask, keys: SignerStore) -> None:
    """The signer checks by itself, whatever was approved before."""
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    _offline(app, "root-classical")
    _import(app, _root_crl(keys, keys.hierarchies["classical"].issuing.serial_number))
    run_signer(app)
    with app.app_context():
        from aineca.models.ra import CertificateRequest

        request = get_session().get(CertificateRequest, number)
        assert request is not None
        assert (request.status, request.failure) == ("failed", "the CA is revoked")


def test_an_expired_ca_awaits_no_crl(app: Flask, keys: SignerStore) -> None:
    cora = _client(app, "cora", "ca")
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        ca.not_after = _now() - DAY
        session.commit()
    page = cora.get("/ca/authorities/issuing-classical").get_data(as_text=True)
    assert "This CA has expired: no new CRL is made for it." in page
    assert "A new CRL is due." not in page
    assert "Ask the signer now" not in page
    french = cora.get("/ca/authorities/issuing-classical?lang=fr").get_data(as_text=True)
    assert '<span class="badge badge--danger">expirée</span>' in french  # une AC
    cora.post("/ca/authorities/issuing-classical/publish")
    assert done_code(cora) == "expired"
    assert not _actions(app, "ca.publish")


def test_crl_pages(app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore) -> None:
    cora = _client(app, "cora", "ca")
    page = cora.get("/ca/authorities/issuing-classical").get_data(as_text=True)
    assert "This CA has no CRL yet." in page
    assert "A new CRL is due." in page
    response = cora.post("/ca/authorities/issuing-classical/publish")
    assert done_code(cora) == "asked"
    _issue(app)
    _publish(app, keys, ocsp_store)
    page = cora.get("/ca/authorities/issuing-classical").get_data(as_text=True)
    assert "A new CRL is due." not in page
    assert "1 of 1 valid ones" in page
    assert f"{BASE}/pki/ocsp" in page

    _offline(app, "root-classical")
    path = "/ca/authorities/root-classical/crl"
    assert "Import a CRL of root-classical" in cora.get(path).get_data(as_text=True)
    assert cora.post(path, data={}).status_code == 400
    response = cora.post(path, data={"crl": (io.BytesIO(b"x"), "root.crl")})
    assert response.status_code == 400
    assert "This is not a CRL" in response.get_data(as_text=True)
    data = _root_crl(keys, keys.hierarchies["classical"].issuing.serial_number, number=2)
    response = cora.post(path, data={"crl": (io.BytesIO(data), "root.crl")})
    assert response.headers["Location"].endswith("root-classical")
    assert done_code(cora) == "crl"
    page = cora.get("/ca/authorities/issuing-classical").get_data(as_text=True)
    assert "This CA is revoked" in page
    assert "Revoke this CA" not in page
    assert _client(app, "ana", "ra").get(path).status_code == 403


def test_every_refusal_has_a_message(app: Flask) -> None:
    import inspect
    import re

    from aineca.blueprints.ca import _refusal

    codes = set(re.findall(r'RevocationError\(\s*"([a-z-]+)"', inspect.getsource(revocation)))
    assert len(codes) > 10
    with app.test_request_context():
        for code in codes:
            assert _refusal(revocation.RevocationError(code, ""))


def test_revoking_a_ca_whose_issuer_is_online(app: Flask, keys: SignerStore) -> None:
    ca_administrator(app, "cora")
    ca_administrator(app, "carl")
    cora = _client(app, "cora", "ca")
    path = "/ca/authorities/issuing-classical/revoke"
    data = {"reason": "superseded", "confirm": "root-classical"}
    assert cora.post(path, data=data).status_code == 400
    data["confirm"] = "issuing-classical"
    assert cora.post(path, data={**data, "reason": ""}).status_code == 409
    proposed = cora.post(path, data=data)
    assert proposed.headers["Location"].endswith("issuing-classical")
    assert done_code(cora) == "proposed"
    assert cora.post(path, data=data).status_code == 409  # proposed already
    page = cora.get("/ca/authorities/issuing-classical").get_data(as_text=True)
    assert "Withdraw my proposal" in page
    assert "This CA is revoked" not in page
    # Its proposer cannot approve it; a second CA administrator does.
    assert cora.post("/ca/proposals/1/approve", data=data).status_code == 409
    carl = _client(app, "carl", "ca")
    wrong = carl.post("/ca/proposals/1/approve", data={"confirm": "root-classical"})
    assert wrong.status_code == 400
    approved = carl.post("/ca/proposals/1/approve", data={"confirm": "issuing-classical"})
    assert approved.headers["Location"].endswith("issuing-classical")
    assert done_code(carl) == "approved"
    publish(app, keys.store, plan=False)  # type: ignore[arg-type]
    serial = keys.hierarchies["classical"].issuing.serial_number
    assert _crl(app, "root-classical").get_revoked_certificate_by_serial_number(serial)
    root = {"reason": "superseded", "confirm": "root-classical"}
    response = cora.post("/ca/authorities/root-classical/revoke", data=root)
    assert "Nobody can revoke a root" in response.get_data(as_text=True)
    # Its certificate cannot be renewed either.
    pem = keys.hierarchies["classical"].issuing.public_bytes(Encoding.PEM).decode()
    response = cora.post("/ca/authorities/issuing-classical/update", data={"pem": pem})
    assert "This CA is revoked" in response.get_data(as_text=True)
    assert _actions(app, "ca.revoke") == [("ca.revoke", "done")]


def test_ca_revocation_api(app: Flask, keys: SignerStore) -> None:
    ca_administrator(app, "carl")  # before the proposal
    headers, client = api_headers(app, "robot", ("ca",)), app.test_client()
    base = "/api/v1/authorities"
    assert client.get(f"{base}/root-classical/crl", headers=headers).status_code == 404
    data = {"crl": _root_crl(keys, number=5).decode()}
    response = client.put(f"{base}/root-classical/crl", json=data, headers=headers)
    assert response.status_code == 409
    _offline(app, "root-classical")
    response = client.put(f"{base}/root-classical/crl", json=data, headers=headers)
    assert response.status_code == 200
    body = client.get(f"{base}/root-classical/crl", headers=headers).get_json()
    assert (body["number"], body["entries"], body["imported"]) == (5, 0, True)
    assert _number(x509.load_pem_x509_crl(body["crl"].encode())) == 5
    revoke = {"reason": "superseded"}
    response = client.post(f"{base}/issuing-classical/revocation", json=revoke, headers=headers)
    assert response.status_code == 409  # its issuer is offline
    response = client.post(f"{base}/issuing-ml-dsa/revocation", json=revoke, headers=headers)
    assert response.status_code == 202
    proposal = response.get_json()
    assert (proposal["kind"], proposal["authority"], proposal["status"]) == (
        "ca.revoke",
        "issuing-ml-dsa",
        "open",
    )
    assert client.get(f"{base}/issuing-ml-dsa", headers=headers).get_json()["revoked_at"] is None
    approval = f"/api/v1/proposals/{proposal['id']}/approval"
    assert client.post(approval, json={}, headers=headers).status_code == 409  # its proposer
    second = api_headers(app, "carl", ("ca",))
    done = client.post(approval, json={}, headers=second)
    assert (done.status_code, done.get_json()["status"]) == (200, "done")
    revoked = client.get(f"{base}/issuing-ml-dsa", headers=headers).get_json()
    assert revoked["revocation_reason"] == "superseded"


# The subscribers' requests ----------------------------------------------------------------


def test_subscribers_ask_for_a_revocation(
    app: Flask, keys: SignerStore, ocsp_store: SoftwareKeyStore
) -> None:
    row = _issue(app)
    sam, rita = _client(app, "sam"), _client(app, "rita")
    page = f"/my/certificates/{row.id}"
    ask = {"reason": "key_compromise", "comment": "My <b>laptop</b> was stolen"}
    assert sam.post(f"{page}/revocation", data={"reason": ""}).status_code == 409
    assert sam.post(f"{page}/revocation", data=ask).status_code == 303
    assert done_code(sam) == "asked"
    assert "a registration officer will decide" in sam.get(page).get_data(as_text=True)
    assert sam.post(f"{page}/revocation", data=ask).status_code == 409
    other = _client(app, "oscar", "subscriber")
    assert other.post(f"{page}/revocation", data=ask).status_code == 404

    assert f"/ra/certificates/{row.id}" in rita.get("/ra/revocations").get_data(as_text=True)
    shown = rita.get(f"/ra/certificates/{row.id}").get_data(as_text=True)
    assert "My &lt;b&gt;laptop&lt;/b&gt; was stolen" in shown
    assert '<option value="key_compromise" selected>' in shown
    # An officer of other profiles sees nothing.
    nora = _client(app, "nora", "ra")
    assert f"/ra/certificates/{row.id}" not in nora.get("/ra/revocations").get_data(as_text=True)

    keep = f"/ra/certificates/{row.id}/keep"
    assert rita.post(keep, data={"why": ""}).status_code == 409
    assert rita.post(keep, data={"why": "It was found"}).status_code == 303
    assert "It was found" in sam.get(page).get_data(as_text=True)
    assert "No revocation request" in rita.get("/ra/revocations").get_data(as_text=True)

    # They can ask again, and the officer accepts by revoking.
    assert sam.post(f"{page}/revocation", data=ask).status_code == 303
    rita.post(f"/ra/certificates/{row.id}/revoke", data={"reason": "key_compromise"})
    assert "This certificate is revoked" in sam.get(page).get_data(as_text=True)
    with app.app_context():
        states = list(
            get_session().scalars(select(RevocationRequest.status).order_by(RevocationRequest.id))
        )
    assert states == ["refused", "accepted"]
    assert [a for a, _o in _actions(app, "revocation.request", "revocation.refuse")] == [
        "revocation.request",
        "revocation.refuse",
        "revocation.request",
    ]
    # The comment stays out of the audit log (ADR 0019).
    with app.app_context():
        entries = audit.list_entries(get_session(), audit.EntryFilter(), 500)
        assert not any("laptop" in str(e.details) for e in entries)
    publish(app, keys.store, plan=False)  # type: ignore[arg-type]
    assert len(_crl(app)) == 1


def test_revocation_requests_api(app: Flask) -> None:
    row, client = _issue(app), app.test_client()
    sam, rita = api_headers(app, "sam"), api_headers(app, "rita")
    mine = f"/api/v1/my/certificates/{row.id}/revocation-requests"
    response = client.post(mine, json={"reason": "superseded", "comment": "x"}, headers=sam)
    assert response.status_code == 201
    number = response.get_json()["id"]
    assert client.post(mine, json={"reason": "superseded"}, headers=sam).status_code == 409
    queue = client.get("/api/v1/registration/revocation-requests", headers=rita).get_json()
    assert [(r["id"], r["subscriber"], r["reason"]) for r in queue] == [
        (number, "sam", "superseded")
    ]
    refusal = f"/api/v1/registration/revocation-requests/{number}/refusal"
    nora = api_headers(app, "nora", ("ra",))
    assert client.post(refusal, json={"reason": "no"}, headers=nora).status_code == 404
    response = client.post(refusal, json={"reason": "Still in use"}, headers=rita)
    assert response.get_json()["status"] == "refused"
    assert client.post(refusal, json={"reason": "again"}, headers=rita).status_code == 409
    assert client.get(mine, headers=sam).get_json()[0]["decision_reason"] == "Still in use"


def test_ocsp_requests_stay_out_of_the_access_log(monkeypatch: pytest.MonkeyPatch) -> None:
    from gunicorn.config import Config

    from aineca.gunicorn_conf import AccessLogger

    logged: list[str] = []
    logger = AccessLogger(Config())
    monkeypatch.setattr(logger, "_access_log_enabled", True)
    monkeypatch.setattr(logger, "atoms", lambda _r, _q, env, _t: {"U": env["PATH_INFO"]})
    monkeypatch.setattr(
        logger.access_log,
        "info",
        lambda *_a, extra: logged.append(extra["request"]["path"]),
    )
    for path in ("/pki/ocsp", "/pki/ocsp/MEow", "/pki/crl/a.crl", "/ra/"):
        logger.access(None, None, {"PATH_INFO": path}, None)
    assert logged == ["/pki/crl/a.crl", "/ra/"]


def test_a_revoked_client_certificate_opens_nothing(app: Flask) -> None:
    app.config["MTLS_BIND"] = "[::]:8443"
    row = _issue(app)
    with app.app_context():
        session = get_session()
        owner = accounts.find(session, "sam")
        assert owner is not None
        session.add(
            ClientCertificate(
                user_id=owner.id,
                fingerprint=row.fingerprint,
                subject="sam",
                issuer="Issuing",
                not_after=_now() + DAY,
            )
        )
        session.commit()
    presented = {"gunicorn.socket": FakeTlsSocket(row.certificate)}
    client = app.test_client()
    assert client.get("/api/v1/me", environ_base=presented).status_code == 200
    _revoke(app, row.id)
    assert client.get("/api/v1/me", environ_base=presented).status_code == 401


def test_a_large_crl_is_made_quickly_and_imported(app: Flask, keys: SignerStore) -> None:
    """More entries than a list of parameters holds, in a file over a megabyte."""
    _offline(app, "root-classical")
    serials = range(10**6, 10**6 + 70_000)
    started = time.monotonic()
    first = _root_crl(keys, *serials)
    # Some 0.5 s here; adding entries one by one took 14 s.
    assert time.monotonic() - started < 3
    assert len(first) > 2 * 1024 * 1024
    cora = _client(app, "cora", "ca")
    path = "/ca/authorities/root-classical/crl"
    for number, data in ((1, first), (2, _root_crl(keys, *serials, number=2))):
        sent = {"crl": (io.BytesIO(data), "root.crl")}
        response = cora.post("/ca/authorities/root-classical/crl", data=sent)
        assert (number, response.status_code) == (number, 303)
    # The API takes the same, in PEM.
    third = _root_crl(keys, *serials, number=3).decode()
    sent_json = {"json": {"crl": third}, "headers": api_headers(app, "cora", ("ca",))}
    assert (
        app.test_client().put("/api/v1/authorities/root-classical/crl", **sent_json).status_code
        == 200
    )
    # Larger than a CRL may be: refused, not cut.
    big = {"crl": (io.BytesIO(first + b"\n" * (revocation.MAX_CRL - len(first) + 1)), "root.crl")}
    assert cora.post(path, data=big).status_code == 400
    # Only the import itself may be that large.
    assert (
        cora.get("/ca/authorities/root-classical/crl", data=b"x" * (2 * 1024 * 1024)).status_code
        == 413
    )
    # The size is allowed before the form is read, so the token check still answers.
    app.config["WTF_CSRF_ENABLED"] = True
    sent = {"crl": (io.BytesIO(first), "root.crl")}
    response = cora.post("/ca/authorities/root-classical/crl", data=sent)
    assert response.status_code == 400


def test_larger_requests_name_real_routes(app: Flask) -> None:
    from aineca.security import LARGER_REQUESTS

    routes = {
        (rule.endpoint, method)
        for rule in app.url_map.iter_rules()
        for method in rule.methods or ()
    }
    assert set(LARGER_REQUESTS) <= routes


def test_a_key_imported_twice_before_is_revoked_under_both_names(
    app: Flask, keys: SignerStore
) -> None:
    """Older servers could hold two CAs for one key: revoking one revokes the other."""
    issuing = keys.hierarchies["classical"].issuing
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        # Older releases could import a key twice.
        session.execute(text("ALTER TABLE certificate_authorities DISABLE TRIGGER aineca_ca_guard"))
        session.execute(
            text(
                "INSERT INTO certificate_authorities (name, parent_id, certificate, fingerprint,"
                " public_key_sha256, subject, serial, algorithm, path_length, not_before,"
                " not_after) SELECT 'twin', parent_id, certificate, :fingerprint,"
                " public_key_sha256, subject, 'abc', algorithm, path_length, not_before,"
                " not_after FROM certificate_authorities WHERE id = :id"
            ),
            {"fingerprint": b"\x01" * 32, "id": ca.id},
        )
        session.execute(text("ALTER TABLE certificate_authorities ENABLE TRIGGER aineca_ca_guard"))
        session.commit()
    _offline(app, "root-classical")
    with pytest.raises(revocation.RevocationError) as caught:
        _import(app, _root_crl(keys, issuing.serial_number))
    assert caught.value.code == "same-key"
    _import(app, _root_crl(keys, issuing.serial_number, 0xABC))
    with app.app_context():
        session = get_session()
        both = [authorities.find(session, name) for name in ("issuing-classical", "twin")]
        assert [found.revoked_at is not None for found in both if found] == [True, True]
        root = authorities.find(session, "root-classical")
        assert root is not None
        listed = {entry.serial for entry in revocation.entries(session, root, None)}
        assert {issuing.serial_number, 0xABC} <= listed


def _renewed_issuing(app: Flask, keys: SignerStore) -> tuple[int, int]:
    """Renew issuing-classical with the same key; give both serial numbers."""
    root_key = next(k for k in keys.store.list_keys() if k.label == "root classical")
    key = next(k for k in keys.store.list_keys() if k.label == "issuing classical")
    before = keys.hierarchies["classical"].issuing
    request = certs.create_request(keys.store, key, before.subject)
    renewed = certs.sign_subordinate(
        keys.store, root_key, keys.hierarchies["classical"].root, request, 10
    )
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        authorities.update_certificate(
            session, ca, actor="cora", data=renewed.public_bytes(Encoding.PEM)
        )
        session.commit()
    return before.serial_number, renewed.serial_number


def _revoked(app: Flask, name: str) -> str | None:
    with app.app_context():
        ca = authorities.find(get_session(), name)
        assert ca is not None
        return ca.revocation_reason


def test_a_ceremony_crl_revokes_every_certificate_of_the_key(app: Flask, keys: SignerStore) -> None:
    earlier, current = _renewed_issuing(app, keys)
    _offline(app, "root-classical")

    def crl(*listed: tuple[int, str], number: int) -> bytes:
        moment = _now()
        key = next(k for k in keys.store.list_keys() if k.label == "root classical")
        made = status.make_crl(
            keys.store,
            key,
            keys.hierarchies["classical"].root,
            [revocation.Entry(serial, moment, reason) for serial, reason in listed],
            number=number,
            this_update=moment,
            next_update=moment + 9 * DAY,
        )
        return made.public_bytes(Encoding.PEM)

    # The current one alone for a compromise: its earlier one must be listed too.
    with pytest.raises(revocation.RevocationError) as caught:
        _import(app, crl((current, "ca_compromise"), number=1))
    assert caught.value.code == "same-key"
    assert _revoked(app, "issuing-classical") is None
    # The earlier certificate superseded: the CA goes on.
    _import(app, crl((earlier, "superseded"), number=1))
    assert _revoked(app, "issuing-classical") is None
    _import(app, crl((earlier, "superseded"), (current, "ca_compromise"), number=2))
    assert _revoked(app, "issuing-classical") == "ca_compromise"
    # Only its issuer lists it: the signers of the others need two CA
    # administrators (ADR 0040).
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "issuing-classical")
        assert ca is not None
        assert ca.parent is not None
        assert ca.revoked_through_id == ca.parent.id
        with pytest.raises(dual.DualError):
            dual.revocation_record(session, ca)


def test_the_signer_refuses_a_key_revoked_under_another_name(app: Flask, keys: SignerStore) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    with app.app_context():
        session = get_session()
        # Older releases could import a key twice.
        session.execute(text("ALTER TABLE certificate_authorities DISABLE TRIGGER aineca_ca_guard"))
        session.execute(
            text(
                "INSERT INTO certificate_authorities (name, parent_id, certificate, fingerprint,"
                " public_key_sha256, subject, serial, algorithm, path_length, not_before,"
                " not_after, revoked_at, revocation_reason) SELECT 'twin', parent_id,"
                " certificate, :fingerprint, public_key_sha256, subject, 'abc', algorithm,"
                " path_length, not_before, not_after, now(), 'key_compromise'"
                " FROM certificate_authorities WHERE name = 'issuing-classical'"
            ),
            {"fingerprint": b"\x01" * 32},
        )
        session.execute(text("ALTER TABLE certificate_authorities ENABLE TRIGGER aineca_ca_guard"))
        session.commit()
    run_signer(app)
    with app.app_context():
        from aineca.models.ra import CertificateRequest

        request = get_session().get(CertificateRequest, number)
        assert request is not None
        assert (request.status, request.failure) == ("failed", "the CA's key is revoked")
