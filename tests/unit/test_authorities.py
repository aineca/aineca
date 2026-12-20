# SPDX-License-Identifier: GPL-3.0-or-later
"""The CA and profile pages and API: import, versions, the legacy exception."""

from __future__ import annotations

import datetime
import hashlib
import io
import re
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError

from aineca import audit, authorities, revocation
from aineca.db import get_session
from aineca.jobs import names
from aineca.models.pki import EarlierCACertificate
from aineca.models.ra import SignerKey
from aineca.models.status import CRL
from aineca.profiles import HIERARCHIES, templates
from tests.conftest import api_headers, done_code, fingerprint_of, sign_in
from tests.pki import TestCA, make_ca
from tests.registration import LOOKUP_INDEXES

pytestmark = pytest.mark.services


@pytest.fixture
def app(db_app: Flask) -> Flask:
    db_app.config["WTF_CSRF_ENABLED"] = False
    return db_app


@pytest.fixture
def client(app: Flask) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, "carole", ("ca",))
    return client


@pytest.fixture(scope="module")
def root() -> TestCA:
    return make_ca("Root")


@pytest.fixture(scope="module")
def issuing(root: TestCA) -> TestCA:
    return make_ca("Issuing", root, path_length=0)


def _import(client: FlaskClient, name: str, ca: TestCA | bytes, **extra: str) -> Any:
    """Import as from the ceremony record: with the fingerprint, unless given."""
    data = ca if isinstance(ca, bytes) else ca.pem
    if "sha256" not in extra:
        extra["sha256"] = fingerprint_of(data)
    return client.post(
        "/ca/import", data={"name": name, "certificate": (io.BytesIO(data), "ca.pem"), **extra}
    )


@pytest.fixture
def with_cas(client: FlaskClient, root: TestCA, issuing: TestCA) -> FlaskClient:
    assert _import(client, "root", root).status_code == 303
    assert _import(client, "issuing", issuing).status_code == 303
    return client


def _audit(app: Flask, prefix: str) -> list[tuple[str, str, dict[str, Any]]]:
    with app.app_context():
        entries = audit.list_entries(get_session(), audit.EntryFilter(), 500)
        return [
            (e.action, e.target, e.details)
            for e in reversed(entries)
            if e.action.startswith(prefix)
        ]


# Authorities -------------------------------------------------------------------------


def test_import_a_hierarchy(app: Flask, with_cas: FlaskClient, issuing: TestCA) -> None:
    html = with_cas.get("/ca/").get_data(as_text=True)
    assert html.index("CN=Root") < html.index("CN=Issuing")
    page = with_cas.get("/ca/authorities/issuing").get_data(as_text=True)
    fingerprint = issuing.certificate.fingerprint(hashes.SHA256()).hex()
    assert fingerprint in page
    assert 'href="/ca/authorities/root"' in page
    imported = _audit(app, "ca.")
    assert [(a, d["name"], d["issuer"]) for a, _t, d in imported] == [
        ("ca.import", "root", ""),
        ("ca.import", "issuing", "root"),
    ]
    assert imported[1][1] == f"ca:{issuing.certificate.subject.rfc4514_string()}"
    assert imported[1][2]["sha256"] == fingerprint


def test_anyone_downloads_certificates_and_chains(
    app: Flask, with_cas: FlaskClient, root: TestCA, issuing: TestCA
) -> None:
    anyone = app.test_client()
    both = [issuing.certificate, root.certificate]
    pem = anyone.get("/authorities/issuing/certificate.pem")
    assert x509.load_pem_x509_certificates(pem.data) == both[:1]
    assert "issuing.pem" in pem.headers["Content-Disposition"]
    der = anyone.get("/authorities/issuing/certificate.crt")
    assert x509.load_der_x509_certificate(der.data) == issuing.certificate
    assert der.mimetype == "application/pkix-cert"
    chain = anyone.get("/authorities/issuing/chain.pem")
    assert x509.load_pem_x509_certificates(chain.data) == both
    assert "issuing-chain.pem" in chain.headers["Content-Disposition"]
    p7b = anyone.get("/authorities/issuing/chain.p7b")
    assert p7b.data[:1] == b"\x30"  # DER, not PEM
    found = pkcs7.load_der_pkcs7_certificates(p7b.data)
    assert sorted(c.serial_number for c in found) == sorted(c.serial_number for c in both)
    assert "issuing-chain.p7b" in p7b.headers["Content-Disposition"]
    for path in ("issuing/certificate.key", "issuing/certificate.p7b", "issuing/chain.crt"):
        assert anyone.get(f"/authorities/{path}").status_code == 404
    assert anyone.get("/authorities/nobody/certificate.pem").status_code == 404
    assert with_cas.get("/ca/authorities/nobody").status_code == 404


def test_trees_are_public(app: Flask, with_cas: FlaskClient, root: TestCA, issuing: TestCA) -> None:
    assert _import(with_cas, "another", make_ca("Another", root)).status_code == 303
    assert _import(with_cas, "below", make_ca("Below", None)).status_code == 303
    pq = make_ca("PQ", key=mldsa.MLDSA87PrivateKey.generate())
    assert _import(with_cas, "pq", pq).status_code == 303
    below = make_ca("PQ below", pq, key=mldsa.MLDSA65PrivateKey.generate())
    assert _import(with_cas, "pq-below", below).status_code == 303
    with app.app_context():
        found = authorities.trees(get_session())
        assert [[ca.name for ca in tree.walk()] for tree in found] == [
            ["below"],
            ["root", "another", "issuing"],
            ["pq", "pq-below"],
        ]
    html = app.test_client().get("/authorities/").get_data(as_text=True)
    for ca in (root, issuing, pq, below):
        assert ca.certificate.fingerprint(hashes.SHA256()).hex() in html
    assert "/ca/authorities/" not in html
    assert "/authorities/issuing/chain.p7b" in html
    assert "/authorities/root/chain.pem" not in html
    assert 'href="/ca/authorities/issuing"' in with_cas.get("/authorities/").get_data(as_text=True)
    p7b = app.test_client().get("/authorities/pq-below/chain.p7b")
    assert len(pkcs7.load_der_pkcs7_certificates(p7b.data)) == 2


def test_no_tree_yet(app: Flask) -> None:
    html = app.test_client().get("/authorities/").get_data(as_text=True)
    assert "No CA yet." in html


def test_public_api(app: Flask, with_cas: FlaskClient, root: TestCA, issuing: TestCA) -> None:
    anyone = app.test_client()
    listed = anyone.get("/api/v1/ca-certificates").json
    assert [(c["name"], c["parent"]) for c in listed] == [("root", None), ("issuing", "root")]
    one = anyone.get("/api/v1/ca-certificates/issuing").json
    assert one["certificate"] == issuing.pem.decode()
    assert one["chain"] == (issuing.pem + root.pem).decode()
    assert anyone.get("/api/v1/ca-certificates/nobody").status_code == 404
    assert anyone.delete("/api/v1/ca-certificates/issuing").status_code == 405
    # Managing the CAs still needs the role.
    assert anyone.get("/api/v1/authorities").status_code == 401


def test_post_quantum_root(client: FlaskClient) -> None:
    root = make_ca("PQ", key=mldsa.MLDSA87PrivateKey.generate())
    assert _import(client, "pq", root).status_code == 303
    assert "ML-DSA-87" in client.get("/ca/").get_data(as_text=True)


def test_fingerprint_is_checked(client: FlaskClient, root: TestCA) -> None:
    response = _import(client, "root", root, sha256="00" * 32)
    assert response.status_code == 400
    assert "may have been replaced" in response.get_data(as_text=True)
    fingerprint = root.certificate.fingerprint(hashes.SHA256()).hex(":").upper()
    assert _import(client, "root", root, sha256=f" {fingerprint} ").status_code == 303


def _signer_holds(app: Flask, ca: TestCA) -> None:
    """As a signer of this instance says it holds the CA's key."""
    key = ca.certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with app.app_context():
        get_session().add(
            SignerKey(public_key_sha256=hashlib.sha256(key).digest(), key_store="s", key_id="k")
        )
        get_session().commit()


def test_an_imported_ca_is_published_at_once(
    app: Flask, client: FlaskClient, root: TestCA, issuing: TestCA, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[tuple[Any, ...]] = []
    monkeypatch.setattr(revocation, "ask", lambda *a: asked.append(a) or True)
    app.config["OCSP_KEYSTORE"] = "ocsp"
    _signer_holds(app, issuing)
    assert _import(client, "root", root).status_code == 303
    assert _import(client, "issuing", issuing).status_code == 303
    with app.app_context():
        found = authorities.find(get_session(), "issuing")
        assert found is not None
        number = found.id
    assert asked == [("s", names.CRL_JOB, number), ("ocsp", names.OCSP_JOB, number)]
    asked.clear()
    other = make_ca("Other issuing", root, path_length=0)
    _signer_holds(app, other)
    body = {"name": "other", "certificate": other.pem.decode(), "sha256": fingerprint_of(other.pem)}
    headers = api_headers(app, "carole", ("ca",))
    created = app.test_client().post("/api/v1/authorities", json=body, headers=headers)
    assert created.status_code == 201
    assert [job for _store, job, _ca in asked] == [names.CRL_JOB, names.OCSP_JOB]


def test_a_ca_from_elsewhere_needs_its_fingerprint(
    app: Flask, client: FlaskClient, root: TestCA, issuing: TestCA
) -> None:
    """The issuer's key is on no signer here, as an offline root's (ADR 0039)."""
    for name, ca in (("root", root), ("issuing", issuing)):
        for typed in ("", " : ", "::::", "\t:"):
            assert _import(client, name, ca, sha256=typed).status_code == 400
        refused = _import(client, name, ca, sha256="")
        assert "No signer of this instance holds the key" in refused.get_data(as_text=True)
        assert _import(client, name, ca).status_code == 303
    newer = make_ca("Issuing", root, key=issuing.key, path_length=0, days=900, age=0)
    page = _update(client, "issuing", newer, sha256="")
    assert page.status_code == 400
    assert "No signer of this instance holds the key" in page.get_data(as_text=True)
    with app.app_context(), pytest.raises(authorities.AuthorityError) as caught:
        authorities.update_certificate(
            get_session(),
            authorities.find(get_session(), "issuing"),  # type: ignore[arg-type]
            actor="t",
            data=make_ca("Issuing", root, key=issuing.key, path_length=0).pem,
        )
    assert caught.value.code == "fingerprint-needed"
    headers = api_headers(app, "carole", ("ca",))
    other = make_ca("Other root")
    body = {"name": "other", "certificate": other.pem.decode()}
    answer = app.test_client().post("/api/v1/authorities", json=body, headers=headers)
    assert answer.status_code == 422
    body["sha256"] = fingerprint_of(other.pem)
    created = app.test_client().post("/api/v1/authorities", json=body, headers=headers)
    assert created.status_code == 201
    renewed = make_ca("Other root", key=other.key, days=900, age=0).pem.decode()
    put = app.test_client().put(
        "/api/v1/authorities/other", json={"certificate": renewed}, headers=headers
    )
    assert put.status_code == 422


def test_a_signer_long_silent_holds_nothing(app: Flask, client: FlaskClient, root: TestCA) -> None:
    _signer_holds(app, root)
    with app.app_context():
        get_session().execute(text("UPDATE signer_keys SET registered = now() - interval '8 days'"))
        get_session().commit()
    assert _import(client, "root", root, sha256="").status_code == 400


def test_a_ca_signed_here_needs_no_fingerprint(
    app: Flask, client: FlaskClient, root: TestCA, issuing: TestCA
) -> None:
    _signer_holds(app, root)
    assert _import(client, "root", root, sha256="").status_code == 303
    assert _import(client, "issuing", issuing, sha256="").status_code == 303
    # Given anyway, it is still compared.
    assert _import(client, "x", make_ca("X", root), sha256="00" * 32).status_code == 400


def _refused(app: Flask, name: str, data: bytes) -> str:
    with app.app_context(), pytest.raises(authorities.AuthorityError) as caught:
        authorities.import_certificate(
            get_session(), actor="t", name=name, data=data, expected_sha256=fingerprint_of(data)
        )
    return caught.value.code


def test_refused_certificates(
    app: Flask, with_cas: FlaskClient, root: TestCA, issuing: TestCA
) -> None:
    weak = make_ca("Weak", key=rsa.generate_private_key(public_exponent=65537, key_size=2048))
    assert _refused(app, "Bad Name", root.pem) == "name"
    assert _refused(app, "root", make_ca("Other").pem) == "exists"
    assert _refused(app, "again", root.pem) == "known"
    assert _refused(app, "x", b"hello") == "unreadable"
    assert _refused(app, "x", root.pem + issuing.pem) == "several"
    assert _refused(app, "x", make_ca("Leaf", root, ca=False).pem) == "not-a-ca"
    assert _refused(app, "x", weak.pem) == "floor"
    p256 = make_ca("P-256", key=ec.generate_private_key(ec.SECP256R1()))
    assert _refused(app, "x", p256.pem) == "floor"
    assert _refused(app, "x", make_ca("Digest", digest=hashes.SHA224()).pem) == "floor"
    assert _refused(app, "x", make_ca("Old", days=1).pem) == "expired"
    assert _refused(app, "x", make_ca("Orphan", make_ca("Elsewhere")).pem) == "issuer"
    # Same issuer name, another key: the signature decides.
    assert _refused(app, "x", make_ca("Impostor", make_ca("Root")).pem) == "issuer"
    assert _refused(app, "x", make_ca("Third", issuing).pem) == "path-length"
    mixed = make_ca("Mixed", root, key=mldsa.MLDSA65PrivateKey.generate())
    assert _refused(app, "x", mixed.pem) == "hierarchy"
    tampered = bytearray(make_ca("Tampered").certificate.public_bytes(serialization.Encoding.DER))
    tampered[-1] ^= 1
    assert _refused(app, "x", bytes(tampered)) == "signature"


def test_a_private_key_is_never_shown_again(client: FlaskClient, root: TestCA) -> None:
    key = root.key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    response = client.post("/ca/import", data={"name": "root", "pem": (root.pem + key).decode()})
    html = response.get_data(as_text=True)
    assert response.status_code == 400
    assert "This file holds a private key" in html
    assert "PRIVATE KEY-----" not in html


def test_remove(app: Flask, with_cas: FlaskClient) -> None:
    assert with_cas.post("/ca/authorities/root/remove").status_code == 409
    _create(with_cas, "web", authority_classical="issuing")
    assert with_cas.post("/ca/authorities/issuing/remove").status_code == 409
    # An earlier version still names it.
    _edit(with_cas, "web", 1, authority_classical="")
    assert with_cas.post("/ca/authorities/issuing/remove").status_code == 409


def test_remove_a_ca_nothing_uses(app: Flask, with_cas: FlaskClient) -> None:
    assert with_cas.post("/ca/authorities/issuing/remove").status_code == 303
    assert with_cas.post("/ca/authorities/root/remove").status_code == 303
    assert [a for a, _t, _d in _audit(app, "ca.remove")] == ["ca.remove", "ca.remove"]


# Profiles ----------------------------------------------------------------------------


# Updating a certificate ----------------------------------------------------------------


def _update(client: FlaskClient, name: str, ca: TestCA, sha256: str | None = None) -> Any:
    sha256 = fingerprint_of(ca.pem) if sha256 is None else sha256
    data = {"certificate": (io.BytesIO(ca.pem), "ca.pem"), "sha256": sha256}
    return client.post(f"/ca/authorities/{name}/update", data=data)


def test_update_the_certificate_of_a_ca(
    app: Flask, with_cas: FlaskClient, root: TestCA, issuing: TestCA
) -> None:
    """The same key and name with a longer life: profiles and children follow."""
    _create(with_cas, "web", **{"authority-classical": "issuing"})
    newer = make_ca("Issuing", root, key=issuing.key, path_length=0, days=700, age=0)
    fingerprint = newer.certificate.fingerprint(hashes.SHA256()).hex()
    response = _update(with_cas, "issuing", newer, fingerprint)
    assert response.headers["Location"].endswith("/ca/authorities/issuing")
    assert done_code(with_cas) == "updated"
    page = with_cas.get("/ca/authorities/issuing").get_data(as_text=True)
    assert "Certificate updated." in page
    assert fingerprint in page
    assert app.test_client().get("/authorities/issuing/certificate.pem").data == newer.pem
    assert 'href="/ca/authorities/issuing"' in with_cas.get("/ca/profiles/web").get_data(
        as_text=True
    )
    ((_action, target, details),) = _audit(app, "ca.update")
    assert target == f"ca:{issuing.certificate.subject.rfc4514_string()}"
    assert details["before"]["certificate"] == issuing.pem.decode()
    assert details["after"]["sha256"] == fingerprint
    # A root too, with the CA below it still in place.
    renewed = make_ca("Root", key=root.key, days=900, age=0)
    assert _update(with_cas, "root", renewed).status_code == 303
    with app.app_context():
        ca = authorities.find(get_session(), "issuing")
        assert ca is not None
        assert [len(authorities.chain(ca)), ca.parent.certificate if ca.parent else b""] == [
            2,
            renewed.certificate.public_bytes(serialization.Encoding.DER),
        ]


def test_refused_updates(with_cas: FlaskClient, root: TestCA, issuing: TestCA) -> None:
    key = issuing.key
    cases = [
        ("issuing", make_ca("Issuing", root, path_length=0, age=0), "is for another key"),
        ("issuing", make_ca("Other", root, key=key, age=0), "is for another CA name"),
        ("issuing", make_ca("Issuing", root, key=key, age=9), "is older than the one in place"),
        ("issuing", make_ca("Issuing", key=key, age=0), "A root stays a root"),
        ("issuing", make_ca("Issuing", make_ca("New"), key=key, age=0), "Import it first"),
        ("issuing", issuing, "has already been imported"),
        ("issuing", make_ca("Issuing", root, key=key, age=0, identifier=b"x"), "key identifier"),
        ("root", make_ca("Root", key=root.key, path_length=0, age=0), "that are below this one"),
    ]
    for name, ca, message in cases:
        response = _update(with_cas, name, ca)
        assert (response.status_code, message in response.get_data(as_text=True)) == (400, True)
    newer = make_ca("Issuing", root, key=key, path_length=0, age=0)
    response = _update(with_cas, "issuing", newer, "00" * 32)
    assert "does not have the fingerprint you gave" in response.get_data(as_text=True)
    assert with_cas.post("/ca/authorities/issuing/update", data={}).status_code == 400
    page = with_cas.get("/ca/authorities/issuing").get_data(as_text=True)
    assert issuing.certificate.fingerprint(hashes.SHA256()).hex() in page


def _revoked(app: Flask, name: str) -> None:
    """Mark a CA revoked, as its issuer's CRL would."""
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, name)
        assert ca is not None
        ca.revoked_at, ca.revocation_reason = audit.chain.now(), "key_compromise"
        session.commit()


def test_a_revoked_ca_takes_its_earlier_certificates_along(
    app: Flask, with_cas: FlaskClient, root: TestCA, issuing: TestCA
) -> None:
    newer = make_ca("Issuing", root, key=issuing.key, path_length=0, days=700, age=0)
    assert _update(with_cas, "issuing", newer).status_code == 303
    _revoked(app, "issuing")
    with app.app_context():
        session = get_session()
        ca = authorities.find(session, "root")
        assert ca is not None
        listed = {entry.serial for entry in revocation.entries(session, ca, None)}
    assert listed == {issuing.certificate.serial_number, newer.certificate.serial_number}
    # Neither certificate comes back under another name.
    assert _refused(app, "again", issuing.pem) == "known"
    third = make_ca("Issuing", root, key=issuing.key, path_length=0, days=800, age=0)
    assert _refused(app, "again", third.pem) == "known-key"


def test_a_renewed_certificate_updates_its_ca(
    app: Flask, with_cas: FlaskClient, root: TestCA, issuing: TestCA
) -> None:
    renewed = make_ca("Issuing", root, key=issuing.key, path_length=0, days=700, age=0)
    assert _refused(app, "issuing-2", renewed.pem) == "known-key"
    response = _import(with_cas, "issuing-2", renewed)
    assert "Another CA already has this key" in response.get_data(as_text=True)
    assert _update(with_cas, "issuing", renewed).status_code == 303
    with app.app_context():
        (kept,) = get_session().query(EarlierCACertificate).all()
        assert kept.serial == f"{issuing.certificate.serial_number:x}"


def _listed_by_root(app: Flask, root: TestCA, *revoked: TestCA) -> None:
    """Store a CRL of the root that lists these CAs."""
    moment = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(root.certificate.subject)
        .last_update(moment - datetime.timedelta(minutes=1))
        .next_update(moment + datetime.timedelta(days=1))
        .add_extension(x509.CRLNumber(7), critical=False)
    )
    for ca in revoked:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(ca.certificate.serial_number)
            .revocation_date(moment - datetime.timedelta(minutes=1))
            .build()
        )
    der = builder.sign(root.key, hashes.SHA384()).public_bytes(serialization.Encoding.DER)
    with app.app_context():
        session = get_session()
        found = authorities.find(session, "root")
        assert found is not None
        session.add(
            CRL(
                authority_id=found.id,
                number=7,
                this_update=moment - datetime.timedelta(minutes=1),
                next_update=moment + datetime.timedelta(days=1),
                entries=len(revoked),
                entries_sha256=bytes(32),
                imported=True,
                crl=der,
                fingerprint=hashlib.sha256(der).digest(),
            )
        )
        session.commit()


def test_a_ca_its_issuer_revoked_is_neither_imported_nor_renewed(
    app: Flask, with_cas: FlaskClient, root: TestCA, issuing: TestCA
) -> None:
    other = make_ca("Other", root, path_length=0)
    renewed = make_ca("Issuing", root, key=issuing.key, path_length=0, days=700, age=0)
    _listed_by_root(app, root, other, renewed)
    assert _refused(app, "other", other.pem) == "revoked"
    with app.app_context():
        session = get_session()
        found = authorities.find(session, "issuing")
        assert found is not None
        with pytest.raises(authorities.AuthorityError) as caught:
            authorities.update_certificate(
                session,
                found,
                actor="t",
                data=renewed.pem,
                expected_sha256=fingerprint_of(renewed.pem),
            )
    assert caught.value.code == "revoked"


def test_the_upgrade_finds_earlier_certificates_in_the_audit_log(
    app: Flask, with_cas: FlaskClient, root: TestCA, issuing: TestCA
) -> None:
    newer = make_ca("Issuing", root, key=issuing.key, path_length=0, days=700, age=0)
    assert _update(with_cas, "issuing", newer).status_code == 303
    with app.app_context():
        session = get_session()
        for statement in (
            "DROP TABLE compromised_keys",
            "DROP TABLE account_openings",
            "ALTER TABLE profiles DROP COLUMN self_approval",
            "DROP TABLE proposals",
            "ALTER TABLE certificate_authorities DROP COLUMN revoked_through_id",
            "DROP TABLE certificate_challenges",
            "DROP TABLE audit_personal_values",
            "DROP TABLE api_token_names",
            "DROP TABLE earlier_ca_certificates",
            "DROP INDEX ix_certificate_authorities_public_key_sha256",
            "DROP INDEX uq_users_confirmed_email",
            "DROP INDEX " + ", ".join(LOOKUP_INDEXES),
            "DROP TABLE audit_verifications",
            "ALTER TABLE users DROP COLUMN setup_by_mail, DROP COLUMN setup_by_hand",
            "DROP TABLE request_messages",
            "ALTER TABLE certificate_requests DROP COLUMN closed_at",
            "ALTER TABLE email_confirmations DROP COLUMN purpose, DROP COLUMN actor",
            "DROP FUNCTION aineca_ca_guard() CASCADE",
            "DROP FUNCTION aineca_crl_guard() CASCADE",
            "UPDATE alembic_version SET version_num = '0014'",
        ):
            session.execute(text(statement))
        session.commit()
    result = app.test_cli_runner().invoke(args=["db", "upgrade"])
    assert result.exit_code == 0, result.output
    with app.app_context():
        (kept,) = get_session().query(EarlierCACertificate).all()
        assert (kept.serial, kept.issuer_id is not None) == (
            f"{issuing.certificate.serial_number:x}",
            True,
        )


def test_the_upgrade_revokes_a_key_condemned_under_another_name(
    app: Flask, with_cas: FlaskClient
) -> None:
    with app.app_context():
        session = get_session()
        # Older releases could import a key twice.
        session.execute(text("ALTER TABLE certificate_authorities DISABLE TRIGGER aineca_ca_guard"))
        session.execute(
            text(
                "INSERT INTO certificate_authorities (name, parent_id, certificate, fingerprint,"
                " public_key_sha256, subject, serial, algorithm, path_length, not_before,"
                " not_after) SELECT 'twin', parent_id, certificate, :fingerprint,"
                " public_key_sha256, subject, 'abc', algorithm, path_length, not_before,"
                " not_after FROM certificate_authorities WHERE name = 'issuing'"
            ),
            {"fingerprint": b"\x01" * 32},
        )
        session.execute(
            text(
                "UPDATE certificate_authorities SET revoked_at = now(),"
                " revocation_reason = 'ca_compromise' WHERE name = 'issuing'"
            )
        )
        for statement in (
            "DROP TABLE compromised_keys",
            "DROP TABLE account_openings",
            "ALTER TABLE profiles DROP COLUMN self_approval",
            "DROP TABLE proposals",
            "ALTER TABLE certificate_authorities DROP COLUMN revoked_through_id",
            "DROP TABLE certificate_challenges",
            "DROP TABLE audit_personal_values",
            "DROP TABLE api_token_names",
            "DROP TABLE earlier_ca_certificates",
            "DROP INDEX ix_certificate_authorities_public_key_sha256",
            "DROP INDEX uq_users_confirmed_email",
            "DROP INDEX " + ", ".join(LOOKUP_INDEXES),
            "DROP TABLE audit_verifications",
            "ALTER TABLE users DROP COLUMN setup_by_mail, DROP COLUMN setup_by_hand",
            "DROP TABLE request_messages",
            "ALTER TABLE certificate_requests DROP COLUMN closed_at",
            "ALTER TABLE email_confirmations DROP COLUMN purpose, DROP COLUMN actor",
            "DROP FUNCTION aineca_ca_guard() CASCADE",
            "DROP FUNCTION aineca_crl_guard() CASCADE",
            "UPDATE alembic_version SET version_num = '0014'",
        ):
            session.execute(text(statement))
        session.commit()
    result = app.test_cli_runner().invoke(args=["db", "upgrade"])
    assert result.exit_code == 0, result.output
    with app.app_context():
        twin = authorities.find(get_session(), "twin")
        assert twin is not None
        assert twin.revocation_reason == "ca_compromise"


def test_the_former_issuer_of_a_ca_stays(
    app: Flask, with_cas: FlaskClient, root: TestCA, issuing: TestCA
) -> None:
    other_root = make_ca("Root")
    assert _import(with_cas, "root-2", other_root).status_code == 303
    moved = make_ca("Issuing", other_root, key=issuing.key, path_length=0, days=700, age=0)
    assert _update(with_cas, "issuing", moved).status_code == 303
    assert _refused_removal(app, "root") == "in-use"


def _refused_removal(app: Flask, name: str) -> str:
    with app.app_context():
        ca = authorities.find(get_session(), name)
        assert ca is not None
        with pytest.raises(authorities.AuthorityError) as caught:
            authorities.remove(get_session(), ca, actor="t")
    return caught.value.code


def test_an_update_keeps_the_hierarchy(
    app: Flask, with_cas: FlaskClient, root: TestCA, issuing: TestCA
) -> None:
    quantum = make_ca("Root", key=mldsa.MLDSA65PrivateKey.generate())
    assert _import(with_cas, "quantum", quantum).status_code == 303
    crossed = make_ca("Issuing", quantum, key=issuing.key, path_length=0, age=0)
    response = _update(with_cas, "issuing", crossed)
    assert "never certifies a key of the other hierarchy" in response.get_data(as_text=True)


def test_the_whole_path_is_checked(app: Flask, with_cas: FlaskClient, root: TestCA) -> None:
    unknown = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.55555.1"), b"\x05\x00")
    assert _refused(app, "x", make_ca("No CRL", root, crl_sign=False).pem) == "crl-sign"
    assert _refused(app, "x", make_ca("Odd", root, extra=((unknown, True),)).pem) == "critical"
    # Not critical, it may stay.
    assert (
        _import(with_cas, "fine", make_ca("Fine", root, extra=((unknown, False),))).status_code
        == 303
    )
    short = make_ca("Short", path_length=1)
    middle = make_ca("Middle", short)
    for name, ca in (("short", short), ("middle", middle)):
        assert _import(with_cas, name, ca).status_code == 303
    assert _refused(app, "x", make_ca("Deep", middle).pem) == "path-length"
    other = make_ca("Other", root)
    assert _import(with_cas, "other", other).status_code == 303
    _revoked(app, "other")
    assert _refused(app, "x", make_ca("Under", other).pem) == "issuer-revoked"


def test_a_ca_is_never_below_itself(app: Flask, with_cas: FlaskClient, root: TestCA) -> None:
    middle = make_ca("Middle", root)
    below = make_ca("Below", middle)
    for name, ca in (("middle", middle), ("below", below)):
        assert _import(with_cas, name, ca).status_code == 303
    looped = make_ca("Middle", below, key=middle.key, age=0)
    response = _update(with_cas, "middle", looped)
    assert "signed by a CA that this one certified" in response.get_data(as_text=True)


def test_api_updates_a_certificate(app: Flask, root: TestCA) -> None:
    client = app.test_client()
    headers = api_headers(app, "robot", ("ca",))
    url = "/api/v1/authorities"
    body = {"name": "root", "certificate": root.pem.decode(), "sha256": fingerprint_of(root.pem)}
    client.post(url, json=body, headers=headers)
    newer = make_ca("Root", key=root.key, days=900, age=0).pem.decode()
    sha256 = fingerprint_of(newer.encode())
    made = client.put(f"{url}/root", json={"certificate": newer, "sha256": sha256}, headers=headers)
    assert (made.status_code, made.json["certificate"]) == (200, newer)
    again = client.put(
        f"{url}/root", json={"certificate": newer, "sha256": sha256}, headers=headers
    )
    assert again.status_code == 409
    other = make_ca("Root", age=0).pem
    sent = {"certificate": other.decode(), "sha256": fingerprint_of(other)}
    refused = client.put(f"{url}/root", json=sent, headers=headers)
    assert refused.status_code == 422


def _form(**changes: Any) -> dict[str, Any]:
    """The TLS server template, as the browser posts it."""
    form: dict[str, Any] = {
        "title": "Web servers",
        "authority-classical": "",
        "key_types": ["ec-p384", "rsa-3072"],
        "key_usage": ["digital_signature"],
        "extended_key_usage": ["server_auth"],
        "subject-CN-rule": "optional",
        "san-dns": "required",
        "max_days": "397",
        "default_days": "90",
    }
    form.update({k.replace("authority_", "authority-"): v for k, v in changes.items()})
    return form


def _create(client: FlaskClient, name: str, **changes: Any) -> None:
    response = client.post("/ca/profiles/new", data={"name": name, **_form(**changes)})
    assert response.status_code == 303, response.get_data(as_text=True)


def _edit(client: FlaskClient, name: str, base: int, **changes: Any) -> Any:
    return client.post(f"/ca/profiles/{name}/edit", data={"base": base, **_form(**changes)})


def test_the_template_fills_the_form_in(with_cas: FlaskClient) -> None:
    html = with_cas.get("/ca/profiles/new?template=tls-server").get_data(as_text=True)
    assert re.search(r'<option value="issuing" selected>', html)  # the only CA
    assert re.search(r'id="extended_key_usage-server_auth"[^>]* checked', html)
    assert not re.search(r'id="key_types-ml-dsa-87"[^>]* checked', html)
    assert not re.search(r'id="legacy_key_types-[^>]* checked', html)
    assert "root (" not in html  # a root never issues to end entities
    assert with_cas.get("/ca/profiles/new?template=nothing").status_code == 404
    assert "template=email" in with_cas.get("/ca/profiles/new").get_data(as_text=True)


def test_versions(app: Flask, with_cas: FlaskClient) -> None:
    _create(with_cas, "web", authority_classical="issuing")
    response = _edit(with_cas, "web", 1, authority_classical="issuing", max_days="90")
    assert response.location.endswith("/ca/profiles/web")
    assert done_code(with_cas) == "saved"
    page = with_cas.get("/ca/profiles/web").get_data(as_text=True)
    assert "90 days" in page
    assert "397 days" not in page
    first = with_cas.get("/ca/profiles/web/versions/1").get_data(as_text=True)
    assert "397 days" in first
    assert "earlier version" in first
    assert with_cas.get("/ca/profiles/web/versions/3").status_code == 404
    again = with_cas.get("/ca/profiles/web/edit?from=1").get_data(as_text=True)
    assert 'name="base" value="2"' in again
    assert 'value="397"' in again
    entries = _audit(app, "profile.")
    assert [a for a, _t, _d in entries] == ["profile.create", "profile.update"]
    assert entries[1][1:] == (
        "profile:web",
        {"version": 2, "changes": {"max_days": {"before": 397, "after": 90}}},
    )


def test_an_unchanged_profile_gets_no_version(app: Flask, with_cas: FlaskClient) -> None:
    _create(with_cas, "web")
    assert _edit(with_cas, "web", 1).location.endswith("/ca/profiles/web")
    assert done_code(with_cas) == "unchanged"
    assert len(_audit(app, "profile.")) == 1


def test_concurrent_changes_do_not_overwrite(with_cas: FlaskClient) -> None:
    _create(with_cas, "web")
    assert _edit(with_cas, "web", 1, title="First").status_code == 303
    response = _edit(with_cas, "web", 1, title="Second")
    assert response.status_code == 409
    html = response.get_data(as_text=True)
    assert "Someone else changed this profile" in html
    assert 'value="Second"' in html  # what was typed is not lost
    assert 'name="base" value="1"' in html
    assert "First" in with_cas.get("/ca/profiles/web").get_data(as_text=True)


def test_versions_are_immutable(app: Flask, with_cas: FlaskClient) -> None:
    _create(with_cas, "web")
    for statement in (
        "UPDATE profile_versions SET author = 'x'",
        "DELETE FROM profile_versions",
        "TRUNCATE profile_versions CASCADE",
    ):
        with app.app_context(), pytest.raises(ProgrammingError, match="cannot be changed"):
            get_session().execute(text(statement))


def test_the_legacy_exception_is_red_and_audited(app: Flask, with_cas: FlaskClient) -> None:
    refused = with_cas.post(
        "/ca/profiles/new", data={"name": "old", **_form(legacy_key_types=["rsa-2048"])}
    )
    assert refused.status_code == 400
    html = refused.get_data(as_text=True)
    assert 'href="#legacy_reason"' in html
    assert re.search(r'id="legacy_reason"[^>]*aria-invalid="true"', html)
    _create(with_cas, "old", legacy_key_types=["rsa-2048"], legacy_reason="Printers, until 2028")
    for path in ("/ca/profiles/", "/ca/profiles/old"):
        assert "badge--danger" in with_cas.get(path).get_data(as_text=True)
    page = with_cas.get("/ca/profiles/old").get_data(as_text=True)
    assert "RSA 2048" in page
    assert "Printers, until 2028" in page
    _edit(with_cas, "old", 1)
    assert "badge--danger" not in with_cas.get("/ca/profiles/old").get_data(as_text=True)
    assert _audit(app, "profile.legacy") == [
        (
            "profile.legacy.allow",
            "profile:old",
            {
                "version": 1,
                "key_types": ["rsa-2048"],
                "before": [],
                "reason": "Printers, until 2028",
            },
        ),
        (
            "profile.legacy.withdraw",
            "profile:old",
            {"version": 2, "key_types": [], "before": ["rsa-2048"], "reason": ""},
        ),
    ]


def test_below_the_exception_nothing_passes(with_cas: FlaskClient) -> None:
    """A forged form cannot put a weak key type among the ordinary ones."""
    for field, value in (("key_types", "rsa-2048"), ("legacy_key_types", "rsa-1024")):
        data = {"name": "x", **_form(**{field: [value], "legacy_reason": "x"})}
        assert with_cas.post("/ca/profiles/new", data=data).status_code == 400


def test_issuing_ca_is_checked(with_cas: FlaskClient) -> None:
    for name, message in (("root", "A root only certifies CAs"), ("nobody", "does not exist")):
        data = {"name": "web", **_form(authority_classical=name)}
        response = with_cas.post("/ca/profiles/new", data=data)
        assert response.status_code == 400
        assert message in response.get_data(as_text=True)


def test_without_an_issuing_ca_the_page_says_so(with_cas: FlaskClient) -> None:
    _create(with_cas, "web")
    assert "without an issuing CA" in with_cas.get("/ca/profiles/web").get_data(as_text=True)


def test_disable_and_enable(app: Flask, with_cas: FlaskClient) -> None:
    _create(with_cas, "web")
    for active, word in (("0", "disabled"), ("0", "disabled"), ("1", "enabled")):
        assert with_cas.post("/ca/profiles/web/state", data={"active": active}).status_code == 303
        assert done_code(with_cas) == word
    assert [a for a, _t, _d in _audit(app, "profile.")][1:] == ["profile.disable", "profile.enable"]


def test_names_are_unique_and_checked(with_cas: FlaskClient) -> None:
    _create(with_cas, "web")
    for name, message in (("web", "This name is taken"), ("Web Server", "A name has 1 to 64")):
        response = with_cas.post("/ca/profiles/new", data={"name": name, **_form()})
        assert response.status_code == 400
        assert message in response.get_data(as_text=True)


@pytest.mark.parametrize("role", ["admin", "ra", "auditor"])
def test_only_ca_administrators(app: Flask, role: str) -> None:
    client = app.test_client()
    sign_in(app, client, f"only-{role}", (role,))
    for path in (
        "/ca/",
        "/ca/import",
        "/ca/profiles/",
        "/ca/profiles/new",
        "/ca/ca-profiles/",
        "/ca/ca-profiles/new/root",
    ):
        assert client.get(path).status_code == 403
    headers = api_headers(app, f"api-{role}", (role,))
    for path in ("/api/v1/authorities", "/api/v1/profiles", "/api/v1/ca-profiles"):
        assert client.get(path, headers=headers).status_code == 403


# API ---------------------------------------------------------------------------------


def _api_content(**changes: Any) -> dict[str, Any]:
    return {**templates.content("tls-server"), "title": "Web", **changes}


def test_api(app: Flask, root: TestCA, issuing: TestCA) -> None:
    client = app.test_client()
    headers = api_headers(app, "robot", ("ca",))
    cas, profiles = "/api/v1/authorities", "/api/v1/profiles"
    for name, ca in (("root", root), ("issuing", issuing)):
        body = {"name": name, "certificate": ca.pem.decode(), "sha256": fingerprint_of(ca.pem)}
        response = client.post(cas, json=body, headers=headers)
        assert response.status_code == 201, response.json
    assert client.post(cas, json=body, headers=headers).status_code == 409
    body = {"name": "x", "certificate": "nonsense"}
    assert client.post(cas, json=body, headers=headers).status_code == 422
    listed = client.get(cas, headers=headers).json
    assert [(c["name"], c["parent"]) for c in listed] == [("root", None), ("issuing", "root")]
    assert client.get(f"{cas}/issuing", headers=headers).json["certificate"] == issuing.pem.decode()
    assert client.get(f"{cas}/nobody", headers=headers).status_code == 404
    assert (
        client.delete(f"{cas}/root", headers=headers, content_type="application/json").status_code
        == 409
    )

    content = _api_content(authorities={"classical": "issuing"})
    body = {"name": "web", "content": content}
    made = client.post(profiles, json=body, headers=headers)
    assert made.status_code == 201, made.json
    assert (made.json["version"], made.json["legacy"]) == (1, False)
    assert client.post(profiles, json=body, headers=headers).status_code == 409
    weak = {"name": "weak", "content": _api_content(legacy_key_types=["ec-p256"])}
    refused = client.post(profiles, json=weak, headers=headers)
    assert refused.status_code == 422
    assert "legacy_reason" in refused.json["errors"]

    change = {"base_version": 1, "content": {**content, "max_days": 90}}
    changed = client.put(f"{profiles}/web", json=change, headers=headers)
    assert (changed.json["version"], changed.json["content"]["max_days"]) == (2, 90)
    assert client.put(f"{profiles}/web", json=change, headers=headers).status_code == 409
    same = {**change, "base_version": 2}
    assert client.put(f"{profiles}/web", json=same, headers=headers).json["version"] == 2
    bad = {"base_version": 2, "content": {**content, "max_days": 0}}
    assert client.put(f"{profiles}/web", json=bad, headers=headers).status_code == 422
    state = client.patch(f"{profiles}/web", json={"active": False}, headers=headers)
    assert state.json["active"] is False
    versions = client.get(f"{profiles}/web/versions", headers=headers).json
    assert [(v["number"], v["content"]["max_days"]) for v in versions] == [(2, 90), (1, 397)]
    assert versions[0]["author"] == "robot (API token tests)"
    assert [p["name"] for p in client.get(profiles, headers=headers).json] == ["web"]
    assert client.get(f"{profiles}/nothing", headers=headers).status_code == 404
    assert (
        client.delete(
            f"{cas}/issuing", headers=headers, content_type="application/json"
        ).status_code
        == 409
    )


def test_api_templates_can_be_posted_back(app: Flask) -> None:
    client = app.test_client()
    headers = api_headers(app, "robot", ("ca",))
    found = client.get("/api/v1/profiles/templates", headers=headers).json
    assert set(found) == set(templates.TEMPLATES)
    for name, content in found.items():
        assert content == templates.content(name, HIERARCHIES)
        body = {"name": name, "content": {**content, "title": name}}
        response = client.post("/api/v1/profiles", json=body, headers=headers)
        assert response.status_code == 201, response.json


def test_api_removes_an_unused_ca(app: Flask, root: TestCA) -> None:
    client = app.test_client()
    headers = api_headers(app, "robot", ("ca",))
    body = {"name": "root", "certificate": root.pem.decode(), "sha256": fingerprint_of(root.pem)}
    client.post("/api/v1/authorities", json=body, headers=headers)
    assert (
        client.delete(
            "/api/v1/authorities/root", headers=headers, content_type="application/json"
        ).status_code
        == 204
    )


def test_every_refusal_has_a_message(app: Flask) -> None:
    import inspect

    from aineca.blueprints.ca import _message

    codes = set(re.findall(r'AuthorityError\(\s*"([a-z-]+)"', inspect.getsource(authorities)))
    assert {"known-key", "crl-sign", "critical", "issuer-revoked", "issuer-expired"} <= codes
    with app.test_request_context():
        for code in codes:
            assert _message(authorities.AuthorityError(code, ""))


def test_a_ca_without_crl_address_says_so(app: Flask, client: FlaskClient, root: TestCA) -> None:
    assert _import(client, "root", root).status_code == 303
    point = x509.DistributionPoint(
        [x509.UniformResourceIdentifier("http://pki.example.org/pki/crl/root.crl")],
        None,
        None,
        None,
    )
    named = make_ca(
        "Named", root, path_length=0, extra=((x509.CRLDistributionPoints([point]), False),)
    )
    assert _import(client, "named", named).status_code == 303
    assert _import(client, "bare", make_ca("Bare", root, path_length=0)).status_code == 303
    warning = "Its certificate gives no address for the CRL of root"
    assert warning in client.get("/ca/authorities/bare").get_data(as_text=True)
    for name in ("named", "root"):
        assert warning not in client.get(f"/ca/authorities/{name}").get_data(as_text=True)
    # Under a revoked CA no new certificate can replace it: no advice to.
    with app.app_context():
        session = get_session()
        session.execute(
            text("UPDATE certificate_authorities SET revoked_at = now() WHERE name = 'root'")
        )
        session.commit()
    assert warning not in client.get("/ca/authorities/bare").get_data(as_text=True)
