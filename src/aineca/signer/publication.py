# SPDX-License-Identifier: GPL-3.0-or-later
"""Jobs that publish revocations, on :data:`aineca.signer.ALLOWED_FUNCTIONS`.

Each takes a CA's number at most, and works out from the database what there is
to sign. Every ten minutes a signer looks for what is due among the keys it
serves (:func:`plan`), so that revocations are published, and CRLs and
responses renewed, even if nobody asks.

- The signer of a CA's key makes its CRL, and certifies the OCSP key.
- The signer of the OCSP key store signs the OCSP responses ahead of time.
"""

from __future__ import annotations

import datetime
import hashlib
import logging
import time
from collections.abc import Iterator
from typing import Any, Final

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from flask import current_app
from rq.job import JobStatus
from sqlalchemy import delete, exists, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.sql import ColumnElement

from aineca import audit, authorities, dual, registration, revocation
from aineca.audit.chain import now
from aineca.cryptofloor import hierarchy, key_algorithm
from aineca.db import get_engine
from aineca.jobs import get_queue
from aineca.keystore import KeyHandle, KeyStore, KeyStoreError
from aineca.models.pki import CertificateAuthority, EarlierCACertificate
from aineca.models.ra import Certificate
from aineca.models.status import CRL, OCSPResponder, OCSPResponse
from aineca.revocation import Entry
from aineca.signer import service, status
from aineca.signer.certificates import CertificateError
from aineca.signer.jobs import CheckpointError, IssuanceError, check_recorded, key_of
from aineca.signer.stores import StoreConfigError, build, parse

log = logging.getLogger("aineca.signer")

# An OCSP response is valid for a day, and signed again after half of it.
OCSP_VALIDITY: Final = datetime.timedelta(hours=24)
OCSP_RENEWAL: Final = datetime.timedelta(hours=12)
# The OCSP key's certificate cannot be revoked, so it is short-lived.
RESPONDER_VALIDITY: Final = datetime.timedelta(days=30)
RESPONDER_RENEWAL: Final = datetime.timedelta(days=15)
# Old CRLs are deleted; the audit log keeps their number and fingerprint.
CRL_KEPT: Final = datetime.timedelta(days=30)
# A failure that comes back with the same reason, at each round of the signer,
# goes to the audit log again only after this long.
FAILURE_REMINDER: Final = datetime.timedelta(days=1)
_BATCH: Final = 200
# Seconds after which a job leaves the rest to another one.
_BUDGET: Final = 240


class PublicationError(RuntimeError):
    """The signer cannot publish: the message says why."""


def _actor(store: KeyStore) -> str:
    return f"aineca-signer@{store.name}"


def publish_crl(authority_id: int) -> dict[str, Any] | None:
    """Sign a CA's CRL, if its last one is a day old or out of date.

    Args:
        authority_id: The CA's number.

    Returns:
        The CRL's number, or None if the last one is still right.

    Raises:
        PublicationError: If this signer cannot make it.
    """
    store = service.current_store()
    with Session(get_engine()) as session:
        ca = session.get(CertificateAuthority, authority_id)
        if ca is None or ca.expired:
            return None
        last = revocation.latest_crl(session, ca)
        if not revocation.outdated(session, ca, last):
            return None
        listed = revocation.entries(session, ca, last)
        number, moment = (last.number + 1 if last else 1), now().replace(microsecond=0)
        details: dict[str, Any] = {"number": number, "entries": len(listed)}
        try:
            _check_revoked_below(session, ca, last, listed)
            crl = status.make_crl(
                store,
                key_of(store, ca),
                x509.load_der_x509_certificate(ca.certificate),
                listed,
                number=number,
                this_update=moment,
                next_update=moment + revocation.CRL_VALIDITY,
            )
        except (IssuanceError, CertificateError, KeyStoreError) as exc:
            raise _failed(
                session, store, ca, action="crl.sign", error=exc, details=details
            ) from exc
        der = crl.public_bytes(serialization.Encoding.DER)
        fingerprint = hashlib.sha256(der).digest()
        session.add(
            CRL(
                authority_id=ca.id,
                number=number,
                this_update=moment,
                next_update=moment + revocation.CRL_VALIDITY,
                entries=len(listed),
                entries_sha256=revocation.digest(listed),
                imported=False,
                crl=der,
                fingerprint=fingerprint,
            )
        )
        session.execute(
            delete(CRL).where(CRL.authority_id == ca.id, CRL.next_update < moment - CRL_KEPT)
        )
        audit.record(
            session,
            actor=_actor(store),
            action="crl.sign",
            target=authorities.target(ca),
            details={**details, "sha256": fingerprint.hex()},
        )
        session.commit()
        _succeeded("crl.sign", ca)
        log.info("CRL %d of CA %s signed, %d entries", number, ca.name, len(listed))
        return {"number": number}


def _check_revoked_below(
    session: Session, ca: CertificateAuthority, last: CRL | None, listed: list[Entry]
) -> None:
    """List only CA certificates this CA issued, newly revoked by two people.

    Every CA certificate filed under this CA must be one it issued, with the
    serial number filed. Each such serial number that the CRL lists and its
    last CRL, signed by this CA, did not: two CA administrators revoked that
    CA, or a CA with its key (ADR 0040). No revocation is taken back.

    Raises:
        IssuanceError: If a certificate is not this CA's, or the audit
            chain does not show the revocation.
    """
    before = _listed_before(ca, last)
    given = _given_to_cas(session, ca)
    for entry in listed:
        if entry.serial in before:
            continue
        try:
            # A serial number given twice: each CA that holds it is revoked.
            for child in given.get(entry.serial, []):
                check_recorded(session, dual.revocation_record(session, child))
        except dual.DualError as exc:
            raise IssuanceError(str(exc)) from exc
        except CheckpointError as exc:
            raise IssuanceError(f"the audit chain does not verify: {exc}") from exc


def _listed_before(ca: CertificateAuthority, last: CRL | None) -> set[int]:
    """The serial numbers of the CA's last CRL, if this CA signed it."""
    if last is None or not last.entries:
        return set()
    try:
        crl = x509.load_der_x509_crl(last.crl)
        issuer = x509.load_der_x509_certificate(ca.certificate)
        signed = crl.issuer == issuer.subject and crl.is_signature_valid(
            issuer.public_key()  # type: ignore[arg-type]
        )
    except (TypeError, ValueError, UnsupportedAlgorithm):
        return set()
    return {entry.serial for entry in revocation.read_entries(crl)} if signed else set()


def _given_to_cas(
    session: Session, ca: CertificateAuthority
) -> dict[int, list[CertificateAuthority]]:
    """The CAs this CA certified, current and earlier certificates, by serial number."""
    held: list[tuple[bytes, str, CertificateAuthority]] = [
        (child.certificate, child.serial, child)
        for child in session.scalars(
            select(CertificateAuthority).where(CertificateAuthority.parent_id == ca.id)
        )
    ]
    for der, serial, holder in session.execute(
        select(EarlierCACertificate.certificate, EarlierCACertificate.serial, CertificateAuthority)
        .join(CertificateAuthority, CertificateAuthority.id == EarlierCACertificate.authority_id)
        .where(EarlierCACertificate.issuer_id == ca.id)
    ):
        held.append((der, serial, holder))
    # Its own certificates, current and earlier: the same key, and the name
    # as each one wrote it, which the certificates it issued then repeat.
    issuers = [
        x509.load_der_x509_certificate(der)
        for der in [
            ca.certificate,
            *session.scalars(
                select(EarlierCACertificate.certificate).where(
                    EarlierCACertificate.authority_id == ca.id
                )
            ),
        ]
    ]
    found: dict[int, list[CertificateAuthority]] = {}
    for der, filed, holder in held:
        try:
            certificate = x509.load_der_x509_certificate(der)
            mine = int(filed, 16) == certificate.serial_number and any(
                _issued_by(certificate, issuer) for issuer in issuers
            )
        except (ValueError, TypeError):
            mine = False
        if not mine:
            raise IssuanceError(f"CA {holder.name} holds a certificate this CA did not issue")
        found.setdefault(certificate.serial_number, []).append(holder)
    return found


def _issued_by(certificate: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        certificate.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
        return False
    return True


def _succeeded(action: str, ca: CertificateAuthority) -> None:
    """Forget a failure: the next one goes to the audit log at once."""
    service.failures.pop((action, ca.id), None)


def _failed(
    session: Session,
    store: KeyStore,
    ca: CertificateAuthority,
    *,
    action: str,
    error: Exception,
    details: dict[str, Any],
) -> PublicationError:
    """Record that something could not be signed.

    Args:
        session: The database session; what it holds is dropped.
        store: The store this signer serves.
        ca: The CA.
        action: What was to be done.
        error: Why it was not.
        details: What is known about it.

    Returns:
        The error to raise.
    """
    target, reason, moment = authorities.target(ca), str(error), now()
    log.error("%s for CA %s: %s", action, ca.name, error)
    session.rollback()
    seen = service.failures
    before = seen.get((action, ca.id))
    # Responses signed before the failure are told only by its entry.
    produced = bool(details.get("responses"))
    if produced or before is None or before[0] != reason or moment - before[1] >= FAILURE_REMINDER:
        audit.record(
            session,
            actor=_actor(store),
            action=action,
            outcome="failed",
            target=target,
            details={**details, "reason": reason},
        )
        session.commit()
        seen[(action, ca.id)] = (reason, moment)
    return PublicationError(reason)


# The OCSP key's certificates ----------------------------------------------------------


def _ocsp_keys() -> dict[str, bytes]:
    """The OCSP key of each hierarchy, read in the OCSP key store itself.

    The database is not asked which key may answer for a CA: whoever writes to
    it could otherwise have their own key certified.

    Returns:
        For each hierarchy, the key whose label comes last, as a DER
        SubjectPublicKeyInfo.

    Raises:
        PublicationError: If the store cannot be read.
    """
    name = current_app.config["OCSP_KEYSTORE"]
    if not name:
        return {}
    try:
        stores = parse(current_app.config["KEYSTORES"])
        if name not in stores:
            raise PublicationError(f"ocsp_keystore: no [keystores.{name}] table")
        found = build(stores[name], demo=current_app.config["DEMO_MODE"]).peek_public_keys()
    except (StoreConfigError, KeyStoreError) as exc:
        raise PublicationError(f"the OCSP key store cannot be read: {exc}") from exc
    keys = {}
    for _label, public in sorted(found):
        try:
            algorithm = key_algorithm(serialization.load_der_public_key(public))
        except ValueError:
            continue
        keys[hierarchy(algorithm)] = public
    return keys


def _certified(session: Session, ca: CertificateAuthority, public_key: bytes) -> bool:
    """Whether an OCSP key has a certificate from a CA, for long enough.

    Args:
        session: The database session.
        ca: The CA.
        public_key: The OCSP key.

    Returns:
        False if one is to be made.
    """
    fingerprint = hashlib.sha256(public_key).digest()
    # A CA that ends sooner cannot certify it for longer.
    enough = min(now() + RESPONDER_RENEWAL, ca.not_after - OCSP_VALIDITY)
    return any(
        present.public_key_sha256 == fingerprint and present.not_after > enough
        for present in revocation.responders(session, ca)
    )


def certify_ocsp_key(authority_id: int) -> dict[str, Any] | None:
    """Let the OCSP key answer for a CA, when its certificate is missing or ends.

    Args:
        authority_id: The CA's number.

    Returns:
        The certificate's serial number, or None if there is nothing to do.

    Raises:
        PublicationError: If this signer cannot make it.
    """
    store = service.current_store()
    if store.name == current_app.config["OCSP_KEYSTORE"]:
        raise PublicationError("the OCSP key store holds OCSP keys only")
    with Session(get_engine()) as session:
        ca = session.get(CertificateAuthority, authority_id)
        if ca is None or ca.is_root or ca.expired:
            return None
        public = _ocsp_keys().get(ca.hierarchy)
        if public is None or _certified(session, ca, public):
            return None
        fingerprint = hashlib.sha256(public).digest()
        details: dict[str, Any] = {"public_key_sha256": fingerprint.hex()}
        moment = now().replace(microsecond=0)
        try:
            certificate = status.certify_responder(
                store,
                key_of(store, ca),
                x509.load_der_x509_certificate(ca.certificate),
                public,
                not_before=moment,
                not_after=moment + RESPONDER_VALIDITY,
            )
        except (IssuanceError, CertificateError, KeyStoreError) as exc:
            raise _failed(
                session, store, ca, action="ocsp.certify", error=exc, details=details
            ) from exc
        serial = f"{certificate.serial_number:x}"
        session.add(
            OCSPResponder(
                authority_id=ca.id,
                public_key_sha256=fingerprint,
                serial=serial,
                certificate=certificate.public_bytes(serialization.Encoding.DER),
                not_before=certificate.not_valid_before_utc,
                not_after=certificate.not_valid_after_utc,
            )
        )
        audit.record(
            session,
            actor=_actor(store),
            action="ocsp.certify",
            target=authorities.target(ca),
            details={
                **details,
                "serial": serial,
                "not_after": certificate.not_valid_after_utc.isoformat(),
            },
        )
        session.commit()
        _succeeded("ocsp.certify", ca)
        log.info("OCSP key certified by CA %s", ca.name)
        revocation.ask(current_app.config["OCSP_KEYSTORE"], revocation.OCSP_JOB, ca.id)
        return {"serial": serial}


# OCSP responses -----------------------------------------------------------------------


def _lacks_response(name: str, moment: datetime.datetime) -> ColumnElement[bool]:
    """The condition for a certificate to need a new OCSP response.

    Args:
        name: The hash algorithm of the response.
        moment: The time.

    Returns:
        The condition: it has none that is recent and still true.
    """
    return ~exists().where(
        OCSPResponse.certificate_id == Certificate.id,
        OCSPResponse.hash == name,
        OCSPResponse.next_update > moment + OCSP_RENEWAL,
        (OCSPResponse.status == "revoked") == Certificate.revoked_at.is_not(None),
    )


def _due(session: Session, ca: CertificateAuthority, name: str, moment: datetime.datetime) -> bool:
    query = select(Certificate.id).where(
        Certificate.authority_id == ca.id,
        Certificate.not_after > moment,
        _lacks_response(name, moment),
    )
    return session.scalars(query.limit(1)).first() is not None


def _batches(
    session: Session, ca: CertificateAuthority, name: str, moment: datetime.datetime
) -> Iterator[list[Any]]:
    """The certificates whose response is to be signed, a few at a time.

    Args:
        session: The database session.
        ca: The CA.
        name: The hash algorithm of the responses.
        moment: The time.

    Yields:
        Rows with ``id``, ``serial``, ``revoked_at`` and ``revocation_reason``.
    """
    after = 0
    while True:
        rows = list(
            session.execute(
                select(
                    Certificate.id,
                    Certificate.serial,
                    Certificate.revoked_at,
                    Certificate.revocation_reason,
                )
                .where(
                    Certificate.authority_id == ca.id,
                    Certificate.not_after > moment,
                    Certificate.id > after,
                    _lacks_response(name, moment),
                )
                .order_by(Certificate.id)
                .limit(_BATCH)
            )
        )
        if not rows:
            return
        yield rows
        after = rows[-1].id


def _responder_key(
    session: Session, store: KeyStore, ca: CertificateAuthority
) -> tuple[KeyHandle, OCSPResponder] | None:
    """The OCSP key to sign with, and its certificate from a CA.

    A key made after this signer started is certified before the signer can
    use it: until it restarts, it goes on with the former one.
    """
    held = {hashlib.sha256(store.public_key(key)).digest(): key for key in store.list_keys()}
    for present in revocation.responders(session, ca):
        if present.public_key_sha256 in held:
            return held[present.public_key_sha256], present
    return None


def sign_ocsp_responses(authority_id: int) -> dict[str, Any] | None:
    """Sign the OCSP responses that a CA's certificates lack, or soon will.

    Args:
        authority_id: The CA's number.

    Returns:
        How many were signed, or None if the CA has not certified a key of
        this store yet.

    Raises:
        PublicationError: If this signer cannot sign them.
    """
    store = service.current_store()
    if store.name != current_app.config["OCSP_KEYSTORE"]:
        raise PublicationError(f"key store {store.name} is not the OCSP key store (ocsp_keystore)")
    deadline, signed, complete = time.monotonic() + _BUDGET, 0, True
    with Session(get_engine()) as session:
        ca = session.get(CertificateAuthority, authority_id)
        found = _responder_key(session, store, ca) if ca is not None else None
        if ca is None or found is None:
            return None
        key, present = found
        certificate = x509.load_der_x509_certificate(present.certificate)
        # Read once: each batch below ends the transaction.
        issuer, responder_end, moment = ca.certificate, present.not_after, now()
        try:
            for name in revocation.HASHES:
                for rows in _batches(session, ca, name, moment):
                    if time.monotonic() > deadline:
                        complete = False
                        break
                    this_update = now().replace(microsecond=0)
                    next_update = min(this_update + OCSP_VALIDITY, responder_end)
                    for row in rows:
                        serial = int(row.serial, 16)
                        revoked = (
                            Entry(
                                serial,
                                row.revoked_at.replace(microsecond=0),
                                row.revocation_reason or "unspecified",
                            )
                            if row.revoked_at
                            else None
                        )
                        values = {
                            "status": "revoked" if revoked else "good",
                            "this_update": this_update,
                            "next_update": next_update,
                            "response": status.sign_response(
                                store,
                                key,
                                certificate,
                                issuer,
                                algorithm=name,
                                serial=serial,
                                revoked=revoked,
                                this_update=this_update,
                                next_update=next_update,
                            ),
                        }
                        session.execute(
                            insert(OCSPResponse)
                            .values(certificate_id=row.id, hash=name, **values)
                            .on_conflict_do_update(
                                index_elements=["certificate_id", "hash"], set_=values
                            )
                        )
                    session.commit()
                    signed += len(rows)
        except (CertificateError, KeyStoreError) as exc:
            raise _failed(
                session, store, ca, action="ocsp.sign", error=exc, details={"responses": signed}
            ) from exc
        # Nobody needs to ask about a certificate that has expired.
        expired = select(Certificate.id).where(
            Certificate.authority_id == ca.id, Certificate.not_after <= moment
        )
        session.execute(delete(OCSPResponse).where(OCSPResponse.certificate_id.in_(expired)))
        if signed:
            audit.record(
                session,
                actor=_actor(store),
                action="ocsp.sign",
                target=authorities.target(ca),
                details={"responses": signed, "public_key_sha256": present.public_key_sha256.hex()},
            )
        session.commit()
        _succeeded("ocsp.sign", ca)
        if signed:
            log.info("%d OCSP responses signed for CA %s", signed, ca.name)
        if not complete:
            revocation.ask(store.name, revocation.OCSP_JOB, ca.id)
    return {"responses": signed}


# What is due --------------------------------------------------------------------------


def _plan(session: Session, store: KeyStore) -> Iterator[tuple[str, int]]:
    """What this signer has to publish now.

    Args:
        session: The database session.
        store: The store it serves.

    Yields:
        Jobs, and the number of the CA each is for.
    """
    served = {hashlib.sha256(store.public_key(key)).digest() for key in store.list_keys()}
    responds = store.name == current_app.config["OCSP_KEYSTORE"]
    moment = now()
    try:
        ocsp_keys = {} if responds else _ocsp_keys()
    except PublicationError as exc:
        log.error("no OCSP key can be certified: %s", exc)
        ocsp_keys = {}
    for ca in session.scalars(select(CertificateAuthority).order_by(CertificateAuthority.id)):
        if ca.expired:
            continue
        if ca.public_key_sha256 in served:
            if revocation.outdated(session, ca, revocation.latest_crl(session, ca)):
                yield revocation.CRL_JOB, ca.id
            public = ocsp_keys.get(ca.hierarchy)
            if public is not None and not ca.is_root and not _certified(session, ca, public):
                yield revocation.RESPONDER_JOB, ca.id
        if (
            responds
            and _responder_key(session, store, ca) is not None
            and any(_due(session, ca, name, moment) for name in revocation.HASHES)
        ):
            yield revocation.OCSP_JOB, ca.id


# A job queued by :func:`resume` has a name of its own, one per request, so
# that it is never queued twice.
RESUMED_PREFIX: Final = "resume-"
KEEP_JOB: Final = frozenset(
    {
        JobStatus.QUEUED,
        JobStatus.STARTED,
        JobStatus.DEFERRED,
        JobStatus.SCHEDULED,
        JobStatus.FAILED,
    }
)


def resume(store: KeyStore) -> int:
    """Queue again, for this signer, the approved requests it has not signed.

    The queue may have lost them (Valkey restarted without its data): the
    signer then takes them up by itself, within minutes, without an officer.

    Args:
        store: The store it serves.

    Returns:
        How many were queued.
    """
    try:
        with Session(get_engine()) as session:
            numbers = [request.id for request in registration.stalled(session, store.name)]
    except SQLAlchemyError as exc:
        cause = str(getattr(exc, "orig", None) or exc).strip().splitlines()[0]
        log.error("approved requests are not looked for (%s); tried again within minutes", cause)
        return 0
    queue = get_queue(registration.SIGNER_QUEUE_PREFIX + store.name)
    sent = 0
    for number in numbers:
        job_id = f"{RESUMED_PREFIX}{number}"
        found = queue.fetch_job(job_id)
        # Waiting or running already; or it failed lately, without saying why
        # to the request (a time limit, say): an officer sends it again.
        if found is not None and found.get_status(refresh=False) in KEEP_JOB:
            continue
        queue.enqueue(
            registration.ISSUE_JOB,
            number,
            job_id=job_id,
            job_timeout=300,
            result_ttl=86400,
            failure_ttl=86400,
        )
        sent += 1
    if sent:
        log.info("%d approved request(s) queued again for signing", sent)
    return sent


def plan(store: KeyStore) -> int:
    """Queue, for this signer itself, whatever is due.

    Args:
        store: The store it serves.

    Returns:
        How many jobs were queued.
    """
    try:
        with Session(get_engine()) as session:
            due = list(_plan(session, store))
    except SQLAlchemyError as exc:
        cause = str(getattr(exc, "orig", None) or exc).strip().splitlines()[0]
        log.error(
            "nothing is published about revocations (%s): run 'aineca-manage db upgrade'; "
            "the signer tries again within minutes",
            cause,
        )
        return 0
    return sum(revocation.ask(store.name, job, authority_id) for job, authority_id in due)
