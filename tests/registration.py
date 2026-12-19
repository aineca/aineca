# SPDX-License-Identifier: GPL-3.0-or-later
"""A working registration authority for tests: CAs, a signer, a profile."""

from __future__ import annotations

import contextlib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from flask import Flask

from aineca import authorities, officers, registration, settings, subscribers
from aineca.auth import accounts
from aineca.db import get_session
from aineca.jobs import SERIALIZER, get_redis
from aineca.jobs.names import signer_queue
from aineca.keystore import KeyAlgorithm
from aineca.keystore.software import Argon2Parameters, SoftwareKeyStore
from aineca.models.ra import Certificate, CertificateRequest
from aineca.profiles import store as profile_store
from aineca.profiles import templates
from aineca.signer import certificates as certs
from aineca.signer import publication, service
from aineca.signer.main import SignerJob
from tests.conftest import fingerprint_of
from tests.workers import QuickWorker

SECRET = b"correct horse battery staple"
STORE = "issuing"
ALGORITHMS = {"classical": KeyAlgorithm.EC_P384, "ml-dsa": KeyAlgorithm.ML_DSA_65}


# Indexes added after the schema of tests that roll it back by hand: they drop them.
LOOKUP_INDEXES = (
    "ix_certificate_requests_profile_id",
    "ix_certificates_serial",
    "ix_certificates_revoked",
    "ix_certificates_authority_id_not_after",
)


@dataclass
class Hierarchy:
    """A root and its issuing CA, whose key is in the signer's store."""

    root: x509.Certificate
    issuing: x509.Certificate


@dataclass
class SignerStore:
    """An open key store and the CAs it serves."""

    store: SoftwareKeyStore
    hierarchies: dict[str, Hierarchy]
    # Ends the CAs' names, when several stores share a database.
    suffix: str = ""


@contextlib.contextmanager
def signer_store(directory: Path, suffix: str = "") -> Iterator[SignerStore]:
    """Create a key store with a classical and a post-quantum hierarchy."""
    SoftwareKeyStore.create(
        STORE, directory, SECRET, kdf=Argon2Parameters(iterations=3, memory_kib=65536, lanes=1)
    )
    store = SoftwareKeyStore(STORE, directory)
    with store.session(SECRET):
        hierarchies = {}
        for name, algorithm in ALGORITHMS.items():
            root_key = store.generate_key(f"root {name}", algorithm)
            key = store.generate_key(f"issuing {name}", algorithm)
            root = certs.create_root(
                store, root_key, certs.parse_subject(f"CN=Root {name},O=AINECA Tests,C=FR"), 20
            )
            csr = certs.create_request(
                store, key, certs.parse_subject(f"CN=Issuing {name},O=AINECA Tests,C=FR")
            )
            issuing = certs.sign_subordinate(store, root_key, root, csr, 10)
            hierarchies[name] = Hierarchy(root, issuing)
        yield SignerStore(store, hierarchies, suffix)


def install(app: Flask, signer: SignerStore) -> None:
    """Import the CAs and attach the signer, as ``aineca-signer serve`` does."""
    with app.app_context():
        session = get_session()
        for name, found in signer.hierarchies.items():
            for role, certificate in (("root", found.root), ("issuing", found.issuing)):
                authorities.import_certificate(
                    session,
                    actor="tests",
                    name=f"{role}-{name}{signer.suffix}",
                    data=certificate.public_bytes(Encoding.PEM),
                    expected_sha256=fingerprint_of(certificate.public_bytes(Encoding.PEM)),
                )
        session.commit()
        service.attach(signer.store)
        assert service.register_keys(signer.store)


def add_profile(
    app: Flask, name: str = "web", template: str = "tls-server", *, suffix: str = "", **changes: Any
) -> None:
    """Create a profile issuing from both test CAs.

    A profile letting officers approve their own requests turns the
    administrators' switch on too, without which it would not count.
    """
    self_approval = bool(changes.pop("self_approval", False))
    content = {
        **templates.content(template, ("classical", "ml-dsa")),
        "title": f"Profile {name}",
        "authorities": {h: f"issuing-{h}{suffix}" for h in ALGORITHMS},
        **changes,
    }
    with app.app_context():
        profile = profile_store.create(get_session(), actor="tests", name=name, content=content)
        if self_approval:
            profile.self_approval = True
            settings.put(get_session(), settings.SELF_APPROVAL, True)
        get_session().commit()


def allow(app: Flask, username: str, profiles: Iterable[str]) -> None:
    """Let an account ask certificates under these profiles."""
    with app.app_context():
        user = accounts.find(get_session(), username)
        assert user is not None
        subscribers.set_profiles(
            get_session(), user, actor="tests", names=profiles, officer=subscribers.UNLIMITED
        )
        get_session().commit()


def attach_everywhere(app: Flask, username: str) -> None:
    """Attach a registration officer to every profile."""
    with app.app_context():
        user = accounts.find(get_session(), username)
        assert user is not None
        officers.set_everywhere(get_session(), user, actor="tests", value=True)
        get_session().commit()


def rule(
    app: Flask, profile: str, approvals: int, names: Iterable[str], **more: bool | None
) -> None:
    """Set a profile's officers and how many must approve, as a CA administrator."""
    with app.app_context():
        found = profile_store.find(get_session(), profile)
        assert found is not None
        officers.set_approval(
            get_session(), found, actor="tests", approvals=approvals, names=names, **more
        )
        get_session().commit()


def make_csr(
    common_name: str = "",
    dns: Iterable[str] = (),
    *,
    key: Any = None,
    names: Iterable[x509.GeneralName] = (),
    subject: x509.Name | None = None,
    extensions: Iterable[x509.ExtensionType] = (),
) -> bytes:
    """Make a PKCS#10 request, in PEM."""
    key = key or ec.generate_private_key(ec.SECP384R1())
    if subject is None:
        attributes = (
            [x509.NameAttribute(x509.NameOID.COMMON_NAME, common_name)] if common_name else []
        )
        subject = x509.Name(attributes)
    builder = x509.CertificateSigningRequestBuilder().subject_name(subject)
    everyone = [*[x509.DNSName(d) for d in dns], *names]
    if everyone:
        builder = builder.add_extension(x509.SubjectAlternativeName(everyone), critical=False)
    for extension in extensions:
        builder = builder.add_extension(extension, critical=False)
    digest = None if "mldsa" in type(key).__module__ else hashes.SHA384()
    return builder.sign(key, digest).public_bytes(Encoding.PEM)


def file_request(app: Flask, username: str, csr: bytes, profile: str = "web", **more: Any) -> int:
    """File a request as a subscriber, and return its number."""
    with app.app_context():
        user = accounts.find(get_session(), username)
        assert user is not None
        request = registration.file_request(
            get_session(), user, actor=username, profile=profile, csr=csr, **more
        )
        get_session().commit()
        return request.id


def approve(app: Flask, number: int, officer: str, **more: Any) -> bool:
    """Approve a request and queue it, as the web application does."""
    with app.app_context():
        session = get_session()
        request = session.get(CertificateRequest, number)
        user = accounts.find(session, officer)
        assert request is not None
        assert user is not None
        more.setdefault("version", request.profile.version)
        registration.approve(session, request, user, actor=officer, **more)
        session.commit()
        return registration.send(session, request)


def run_signer(app: Flask) -> None:
    """Run the signer's waiting jobs, with its allow-list."""
    with app.app_context():
        QuickWorker(
            [signer_queue(STORE)],
            connection=get_redis(),
            serializer=SERIALIZER,
            job_class=SignerJob,
        ).work(burst=True)


def publish(app: Flask, store: SoftwareKeyStore, *, plan: bool = True) -> None:
    """Let a signer look for the CRLs and OCSP work that are due, then do it."""
    service.attach(store)
    with app.app_context():
        if plan:
            publication.plan(store)
        QuickWorker(
            [signer_queue(store.name)],
            connection=get_redis(),
            serializer=SERIALIZER,
            job_class=SignerJob,
        ).work(burst=True)


def certificate_of(app: Flask, number: int) -> Certificate:
    """The certificate issued for a request."""
    with app.app_context():
        request = get_session().get(CertificateRequest, number)
        assert request is not None
        assert request.status == "issued", request.failure
        found = request.certificate
        assert found is not None
        _ = found.authority.parent
        return found
