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
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from flask import current_app
from rq.job import JobStatus
from sqlalchemy import delete, exists, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, aliased
from sqlalchemy.sql import ColumnElement

from aineca import audit, authorities, dual, registration, revocation
from aineca.audit.chain import now
from aineca.cryptofloor import hierarchy, key_algorithm
from aineca.db import get_engine
from aineca.jobs import get_queue
from aineca.jobs.names import CRL_JOB, ISSUE_JOB, OCSP_JOB, RESPONDER_JOB, signer_queue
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
        try:
            kept = _remembered(ca)
        except IssuanceError as exc:
            raise _failed(session, store, ca, action="crl.sign", error=exc, details={}) from exc
        if not _crl_due(session, ca, last, kept):
            return None
        before = kept.entries if kept else ()
        listed = revocation.entries(session, ca, last, before=before)
        number = max(last.number if last else 0, kept.number if kept else 0) + 1
        moment = now().replace(microsecond=0)
        details: dict[str, Any] = {"number": number, "entries": len(listed)}
        if kept is not None and (last is None or last.fingerprint != kept.fingerprint):
            # The database lacks the CRL this signer signed last: what it
            # listed is listed again, whatever the database says now.
            known = {e.serial for e in revocation.entries(session, ca, last)}
            restored = sorted(f"{e.serial:x}" for e in listed if e.serial not in known)
            details["restored"] = restored
            log.warning(
                "CA %s: the database lacks CRL %d that this signer signed; %d entries kept",
                ca.name,
                kept.number,
                len(restored),
            )
        try:
            _check_revoked_below(session, ca, last, listed, kept)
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
        _remember(ca, der)
        _succeeded("crl.sign", ca)
        log.info("CRL %d of CA %s signed, %d entries", number, ca.name, len(listed))
        return {"number": number}


@dataclass(frozen=True)
class Kept:
    """The last CRL a signer signed for a CA, as it wrote it down."""

    number: int
    entries: tuple[Entry, ...]
    fingerprint: bytes


def _memory(ca: CertificateAuthority) -> Path | None:
    """Where the signer writes down a CA's last CRL: one file per name and key."""
    found = service.state_dir()
    if found is None:
        return None
    subject = x509.load_der_x509_certificate(ca.certificate).subject.public_bytes()
    name = hashlib.sha256(ca.public_key_sha256 + subject).hexdigest()
    return found / f"crl-{name}.der"


def _remembered(ca: CertificateAuthority) -> Kept | None:
    """The last CRL this signer signed for a CA, if it wrote one down.

    Raises:
        IssuanceError: If the file is there, but the CA did not sign it.
    """
    path = _memory(ca)
    if path is None or not path.exists():
        return None
    try:
        der = path.read_bytes()
        crl = x509.load_der_x509_crl(der)
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except (OSError, ValueError, x509.ExtensionNotFound) as exc:
        raise IssuanceError(f"{path} cannot be read: {exc}") from exc
    if not _signed_by(crl, ca):
        raise IssuanceError(f"{path} is not a CRL of this CA")
    return Kept(number, revocation.listed_by(ca, der), hashlib.sha256(der).digest())


def _signed_by(crl: x509.CertificateRevocationList, ca: CertificateAuthority) -> bool:
    try:
        issuer = x509.load_der_x509_certificate(ca.certificate)
        return crl.issuer == issuer.subject and crl.is_signature_valid(
            issuer.public_key()  # type: ignore[arg-type]
        )
    except (TypeError, ValueError, UnsupportedAlgorithm):
        return False


def _remember(ca: CertificateAuthority, der: bytes) -> None:
    """Write down the CRL just signed, so that the database cannot make it forget."""
    path = _memory(ca)
    if path is None:
        return
    try:
        service.keep(path, der)
    except OSError as exc:
        log.error("CA %s: the CRL just signed cannot be written down: %s", ca.name, exc)


def _crl_due(
    session: Session, ca: CertificateAuthority, last: CRL | None, kept: Kept | None
) -> bool:
    """Whether a CA needs a new CRL, or the database lacks the last one signed."""
    if kept is not None and (last is None or last.fingerprint != kept.fingerprint):
        return True
    return revocation.outdated(session, ca, last)


def _check_revoked_below(
    session: Session,
    ca: CertificateAuthority,
    last: CRL | None,
    listed: list[Entry],
    kept: Kept | None = None,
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
    before = _listed_before(ca, last) | {entry.serial for entry in (kept.entries if kept else ())}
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
    if last is None:
        return set()
    return {entry.serial for entry in revocation.listed_by(ca, last.crl)}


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
        revocation.ask(current_app.config["OCSP_KEYSTORE"], OCSP_JOB, ca.id)
        return {"serial": serial}


# OCSP responses -----------------------------------------------------------------------


def _revoked_here(ca: CertificateAuthority) -> ColumnElement[bool]:
    """The condition for a certificate to be revoked: itself, or any of its serial number.

    Older releases could hold two CAs for one key: a certificate of the same
    serial number under either is revoked if one of them is.
    """
    other = aliased(Certificate)
    return or_(
        Certificate.revoked_at.is_not(None),
        exists().where(
            other.serial == Certificate.serial,
            other.authority_id.in_(revocation.same_key(ca)),
            other.revoked_at.is_not(None),
        ),
    )


def _lacks_response(
    ca: CertificateAuthority, name: str, moment: datetime.datetime
) -> ColumnElement[bool]:
    """The condition for a certificate to need a new OCSP response.

    Args:
        ca: The CA.
        name: The hash algorithm of the response.
        moment: The time.

    Returns:
        The condition: it has none that is recent and still true.
    """
    return ~exists().where(
        OCSPResponse.certificate_id == Certificate.id,
        OCSPResponse.hash == name,
        OCSPResponse.next_update > moment + OCSP_RENEWAL,
        (OCSPResponse.status == "revoked") == _revoked_here(ca),
    )


def _due(session: Session, ca: CertificateAuthority, name: str, moment: datetime.datetime) -> bool:
    query = select(Certificate.id).where(
        Certificate.authority_id == ca.id,
        Certificate.not_after > moment,
        _lacks_response(ca, name, moment),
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
                    _lacks_response(ca, name, moment),
                )
                .order_by(Certificate.id)
                .limit(_BATCH)
            )
        )
        if not rows:
            return
        yield rows
        after = rows[-1].id


def _revoked_elsewhere(
    session: Session, ca: CertificateAuthority, serials: list[str]
) -> dict[int, Entry]:
    """Serial numbers revoked under a CA of the same key, each at its first revocation.

    Args:
        session: The database session.
        ca: The CA.
        serials: The serial numbers, in hexadecimal.

    Returns:
        Their revocations, by serial number.
    """
    found: dict[int, Entry] = {}
    rows = session.execute(
        select(Certificate.serial, Certificate.revoked_at, Certificate.revocation_reason)
        .where(
            Certificate.authority_id.in_(revocation.same_key(ca)),
            Certificate.revoked_at.is_not(None),
            Certificate.serial.in_(serials),
        )
        .order_by(Certificate.revoked_at.desc())
    )
    for serial, date, reason in rows:
        if date is not None:  # always, by the query
            number = int(serial, 16)
            found[number] = Entry(number, date.replace(microsecond=0), reason or "unspecified")
    return found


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
        # What the CA's last CRL lists stays revoked, whatever the rows say.
        last = revocation.latest_crl(session, ca)
        listed = {e.serial: e for e in (revocation.listed_by(ca, last.crl) if last else ())}
        try:
            for name in revocation.HASHES:
                for rows in _batches(session, ca, name, moment):
                    if time.monotonic() > deadline:
                        complete = False
                        break
                    this_update = now().replace(microsecond=0)
                    next_update = min(this_update + OCSP_VALIDITY, responder_end)
                    others = _revoked_elsewhere(session, ca, [row.serial for row in rows])
                    for row in rows:
                        serial = int(row.serial, 16)
                        revoked = (
                            Entry(
                                serial,
                                row.revoked_at.replace(microsecond=0),
                                row.revocation_reason or "unspecified",
                            )
                            if row.revoked_at
                            else others.get(serial) or listed.get(serial)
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
            revocation.ask(store.name, OCSP_JOB, ca.id)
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
            try:
                due = _crl_due(session, ca, revocation.latest_crl(session, ca), _remembered(ca))
            except IssuanceError:
                due = True  # the job says why it cannot
            if due:
                yield CRL_JOB, ca.id
            public = ocsp_keys.get(ca.hierarchy)
            if public is not None and not ca.is_root and not _certified(session, ca, public):
                yield RESPONDER_JOB, ca.id
        if (
            responds
            and _responder_key(session, store, ca) is not None
            and any(_due(session, ca, name, moment) for name in revocation.HASHES)
        ):
            yield OCSP_JOB, ca.id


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
    queue = get_queue(signer_queue(store.name))
    sent = 0
    for number in numbers:
        job_id = f"{RESUMED_PREFIX}{number}"
        found = queue.fetch_job(job_id)
        # Waiting or running already; or it failed lately, without saying why
        # to the request (a time limit, say): an officer sends it again.
        if found is not None and found.get_status(refresh=False) in KEEP_JOB:
            continue
        queue.enqueue(
            ISSUE_JOB,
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
