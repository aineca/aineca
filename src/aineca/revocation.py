# SPDX-License-Identifier: GPL-3.0-or-later
"""Publishing which certificates are revoked: CRLs and OCSP (ADR 0033).

The signers make the CRLs and the OCSP responses ahead of time, and this module
hands them out: answering a client never needs a private key. A CA whose key
no signer serves, such as an offline root, has its CRL made in a ceremony
and imported here.
"""

from __future__ import annotations

import datetime
import functools
import hashlib
from collections import OrderedDict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID
from flask import current_app
from redis.exceptions import RedisError
from sqlalchemy import ColumnElement, Text, any_, bindparam, func, or_, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Session

from aineca import audit, authorities, readx509, registration
from aineca.audit.chain import now
from aineca.jobs import get_queue
from aineca.jobs.names import CRL_JOB, OCSP_JOB, signer_queue
from aineca.models.pki import CertificateAuthority, EarlierCACertificate
from aineca.models.ra import Certificate
from aineca.models.status import CRL, OCSPResponder, OCSPResponse

# The largest CRL file taken, in PEM or DER: some 300,000 entries.
MAX_CRL: Final = 16 * 1024 * 1024
MAX_REQUEST: Final = 8 * 1024
MAX_NUMBER: Final = 2**63 - 1

# A CRL is valid for a week and made anew every day, or at the next revocation.
CRL_VALIDITY: Final = datetime.timedelta(days=7)
CRL_PERIOD: Final = datetime.timedelta(days=1)
# A revoked certificate stays listed this long after it expires (RFC 5280, 3.3).
KEPT_AFTER_EXPIRY: Final = CRL_VALIDITY
# How long clients may keep an OCSP response.
CACHE: Final = datetime.timedelta(hours=1)

REASONS: Final[dict[str, x509.ReasonFlags]] = {
    reason.name: reason
    for reason in x509.ReasonFlags
    if reason not in {x509.ReasonFlags.certificate_hold, x509.ReasonFlags.remove_from_crl}
}
# Reasons that condemn the key itself, so every certificate of it: an
# earlier certificate superseded, say, leaves its CA in service.
KEY_REASONS: Final = frozenset({"key_compromise", "ca_compromise"})
# RFC 5280, 5.3.1, for a CA's certificate.
CA_REASONS: Final = (
    "unspecified",
    "ca_compromise",
    "affiliation_changed",
    "superseded",
    "cessation_of_operation",
    "privilege_withdrawn",
)
HASHES: Final[dict[str, hashes.HashAlgorithm]] = {
    # Most clients name the CA with SHA-1 (RFC 5019). It proves nothing there.
    "sha1": hashes.SHA1(),  # noqa: S303  # nosec B303  # nosemgrep: insecure-hash-algorithm-sha1
    "sha256": hashes.SHA256(),
}


class RevocationError(ValueError):
    """Raised for an action that is refused; ``code`` names the reason."""

    def __init__(self, code: str, message: str) -> None:
        """Create the error.

        Args:
            code: A short reason, such as ``older``.
            message: The explanation, in English.
        """
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class Entry:
    """A revoked certificate, as a CRL lists it."""

    serial: int
    date: datetime.datetime
    reason: str


# Addresses ----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Addresses:
    """Where a CA's certificates say its status is published.

    Attributes:
        crl: Its CRL.
        issuer: Its certificate.
        ocsp: The OCSP responder, or nothing if none answers for this CA.
    """

    crl: str
    issuer: str
    ocsp: str = ""


def addresses(ca: CertificateAuthority, *, ocsp_ready: bool) -> Addresses | None:
    """The addresses to put in the certificates a CA issues.

    They use plain HTTP: what they serve is signed, and checking the
    certificate of an HTTPS server could need these very files (RFC 5280, 8).

    Args:
        ca: The CA.
        ocsp_ready: Whether OCSP answers for this CA.

    Returns:
        The addresses, or None until ``VALIDATION_URL`` is set.
    """
    base = current_app.config["VALIDATION_URL"].rstrip("/")
    if not base:
        return None
    return Addresses(
        crl=f"{base}/pki/crl/{ca.name}.crl",
        issuer=f"{base}/pki/ca/{ca.name}.crt",
        ocsp=f"{base}/pki/ocsp" if ocsp_ready else "",
    )


def _names_crl(extensions: x509.Extensions) -> bool:
    try:
        return bool(extensions.get_extension_for_class(x509.CRLDistributionPoints).value)
    except x509.ExtensionNotFound:
        return False


def names_its_crl(ca: CertificateAuthority) -> bool:
    """Whether a CA's certificate says where the CRL that would revoke it is.

    A root's never does: nothing above it revokes it.

    Args:
        ca: The CA.

    Returns:
        True for a root, or a subordinate CA whose certificate names a CRL.
    """
    if ca.is_root:
        return True
    return _names_crl(x509.load_der_x509_certificate(ca.certificate).extensions)


@dataclass(frozen=True, slots=True)
class Reach:
    """How the revocation of a certificate reaches the programs that check it.

    Attributes:
        crl: ``soon`` when the certificate names its CRL and a signer makes
            it (or the CRL lists it already), ``ceremony`` when it names a
            CRL made in a ceremony, empty when it names none.
        ocsp: Whether it names OCSP, and OCSP answers for its CA.
    """

    crl: str
    ocsp: bool


def reach(session: Session, certificate: Certificate) -> Reach:
    """Say how the revocation of a certificate is published.

    What the certificate names counts, not what AINECA is set to now: an
    address set later is not in the certificates issued before.

    Args:
        session: The database session.
        certificate: The certificate.

    Returns:
        Where its revocation is published.
    """
    found = x509.load_der_x509_certificate(certificate.certificate).extensions
    crl_named = _names_crl(found)
    try:
        access = found.get_extension_for_class(x509.AuthorityInformationAccess).value
        ocsp_named = any(a.access_method == AuthorityInformationAccessOID.OCSP for a in access)
    except x509.ExtensionNotFound:
        ocsp_named = False
    ca = certificate.authority
    # A signer away for a while makes the CRL when it is back.
    online = registration.served_by(session, ca, within=registration.EXPECTED_BACK)
    last = latest_crl(session, ca)
    listed = (
        certificate.revoked_at is not None
        and last is not None
        and last.this_update >= certificate.revoked_at
    )
    crl = "" if not crl_named else "soon" if online or listed else "ceremony"
    return Reach(crl=crl, ocsp=ocsp_named and responder(session, ca) is not None)


# CRLs ---------------------------------------------------------------------------------


def latest_crl(session: Session, ca: CertificateAuthority) -> CRL | None:
    """The CRL in force.

    Args:
        session: The database session.
        ca: The CA.

    Returns:
        The one with the highest number, or None.
    """
    query = select(CRL).where(CRL.authority_id == ca.id).order_by(CRL.number.desc())
    return session.scalars(query.limit(1)).first()


def published(session: Session) -> set[int]:
    """The CAs that have a CRL.

    Args:
        session: The database session.

    Returns:
        Their numbers.
    """
    return set(session.scalars(select(CRL.authority_id).distinct()))


def read_entries(crl: x509.CertificateRevocationList) -> list[Entry]:
    """What a CRL lists.

    Args:
        crl: The CRL.

    Returns:
        Its entries.

    Raises:
        RevocationError: If one of them is not for good: AINECA has no
            certificate on hold.
    """
    found = []
    for revoked in crl:
        try:
            reason = revoked.extensions.get_extension_for_class(x509.CRLReason).value.reason
        except x509.ExtensionNotFound:
            reason = x509.ReasonFlags.unspecified
        if reason.name not in REASONS:
            raise RevocationError("hold", f"certificate {revoked.serial_number:x} is on hold")
        found.append(Entry(revoked.serial_number, revoked.revocation_date_utc, reason.name))
    return found


def same_key(ca: CertificateAuthority) -> Any:
    """The numbers of the CAs with a CA's key, itself included, as a query.

    Older releases could import one key twice, as two CAs: what either
    revoked, both list.

    Args:
        ca: The CA.

    Returns:
        The query.
    """
    return select(CertificateAuthority.id).where(
        CertificateAuthority.public_key_sha256 == ca.public_key_sha256
    )


def entries(
    session: Session,
    ca: CertificateAuthority,
    last: CRL | None,
    *,
    before: Iterable[Entry] = (),
) -> list[Entry]:
    """What a CA's next CRL has to list.

    That is the certificates revoked here, and whatever an earlier CRL of the
    CA listed, until the certificate has expired: a revocation is for good,
    whatever the database says now, and some CAs were never imported. Only
    what the CA signed counts; the number of entries a row gives is not read.

    Args:
        session: The database session.
        ca: The CA.
        last: Its last CRL, if any.
        before: Entries of earlier CRLs that the caller knows the CA signed,
            such as the last one a signer remembers.

    Returns:
        The entries, by serial number.
    """
    found: dict[int, Entry] = {}
    mine = same_key(ca)
    # A CA revoked by the imported CRL of another issuer: that one lists it.
    listed_here = or_(
        CertificateAuthority.revoked_through_id.is_(None),
        CertificateAuthority.revoked_through_id.in_(mine),
    )
    issued = session.execute(
        select(Certificate.serial, Certificate.revoked_at, Certificate.revocation_reason).where(
            Certificate.authority_id.in_(mine),
            Certificate.revoked_at.is_not(None),
            Certificate.not_after > now() - KEPT_AFTER_EXPIRY,
        )
    )
    below = session.execute(
        select(
            CertificateAuthority.serial,
            CertificateAuthority.revoked_at,
            CertificateAuthority.revocation_reason,
        ).where(
            CertificateAuthority.parent_id.in_(mine),
            CertificateAuthority.revoked_at.is_not(None),
            listed_here,
        )
    )
    # A revoked CA's earlier certificates, for the same key, are revoked with it.
    earlier = session.execute(
        select(
            EarlierCACertificate.serial,
            CertificateAuthority.revoked_at,
            CertificateAuthority.revocation_reason,
        )
        .join(CertificateAuthority, CertificateAuthority.id == EarlierCACertificate.authority_id)
        .where(
            EarlierCACertificate.issuer_id.in_(mine),
            CertificateAuthority.revoked_at.is_not(None),
            listed_here,
        )
    )
    for serial, date, reason in (*issued, *below, *earlier):
        number = int(serial, 16)
        found[number] = Entry(number, date.replace(microsecond=0), reason or "unspecified")
    listed = [*(listed_by(ca, last.crl) if last is not None else ()), *before]
    missing = {e.serial: e for e in listed if e.serial not in found}
    if missing:
        expired = session.scalars(
            select(Certificate.serial).where(
                Certificate.authority_id.in_(mine),
                Certificate.not_after <= now() - KEPT_AFTER_EXPIRY,
                # One array, however many: a list of parameters stops at 65,535.
                Certificate.serial == any_(_texts([f"{serial:x}" for serial in missing])),
            )
        )
        for serial in expired:
            missing.pop(int(serial, 16), None)
        found.update(missing)
    return sorted(found.values(), key=lambda e: e.serial)


# What the last CRLs read listed, by the SHA-256 of their DER and of their
# CA's certificate: a CA's page and every round of the signer look at the same
# CRL again and again. At most this many entries in all are kept in each
# process; a larger CRL is read each time.
_LISTED_IN: OrderedDict[bytes, tuple[Entry, ...]] = OrderedDict()
_LISTED_KEPT: Final = 100_000


def listed_by(ca: CertificateAuthority, der: bytes) -> tuple[Entry, ...]:
    """What a CRL lists, if the CA signed it; read once while among the last ones.

    Args:
        ca: The CA.
        der: The CRL, in DER.

    Returns:
        Its entries; none if it cannot be read, or the CA did not sign it.
    """
    key = hashlib.sha256(der + ca.certificate).digest()
    found = _LISTED_IN.get(key)
    if found is not None:
        _LISTED_IN.move_to_end(key)
        return found
    try:
        crl = x509.load_der_x509_crl(der)
        issuer = x509.load_der_x509_certificate(ca.certificate)
        signed = crl.issuer == issuer.subject and crl.is_signature_valid(
            issuer.public_key()  # type: ignore[arg-type]
        )
        found = tuple(read_entries(crl)) if signed else ()
    except (TypeError, ValueError, UnsupportedAlgorithm, RevocationError):
        found = ()
    if len(found) <= _LISTED_KEPT:
        _LISTED_IN[key] = found
        while sum(len(kept) for kept in _LISTED_IN.values()) > _LISTED_KEPT:
            _LISTED_IN.popitem(last=False)
    return found


def _texts(values: list[str]) -> Any:
    """Texts sent as one array parameter, for ``== any_(...)``."""
    return bindparam("texts", values, type_=ARRAY(Text))


def digest(listed: Iterable[Entry]) -> bytes:
    """Summarise what a CRL lists, to tell whether the next one would differ.

    Args:
        listed: The entries.

    Returns:
        Their SHA-256, whatever their order.
    """
    lines = sorted(f"{entry.serial:x} {entry.reason}" for entry in listed)
    return hashlib.sha256("\n".join(lines).encode()).digest()


def outdated(session: Session, ca: CertificateAuthority, last: CRL | None) -> bool:
    """Whether a CA needs a new CRL: every day, or when its entries change.

    Args:
        session: The database session.
        ca: The CA.
        last: Its last CRL, if any.

    Returns:
        True if the signer should make one.
    """
    if last is None or last.imported or now() - last.this_update >= CRL_PERIOD:
        return True
    return last.entries_sha256 != digest(entries(session, ca, last))


def _load_crl(data: bytes) -> x509.CertificateRevocationList:
    try:
        return readx509.crl(data)
    except readx509.UnreadableError:
        raise RevocationError("unreadable", "this is not a CRL in PEM or DER") from None


def check_crl(data: bytes, issuer: x509.Certificate) -> tuple[x509.CertificateRevocationList, int]:
    """Read a CRL and check, as a relying party would, that a CA signed it.

    Args:
        data: The CRL, in PEM or DER.
        issuer: The CA's certificate.

    Returns:
        The CRL and its number.

    Raises:
        RevocationError: If it is not a complete CRL of this CA.
    """
    crl = _load_crl(data)
    if crl.issuer != issuer.subject:
        raise RevocationError("other-issuer", "this is the CRL of another CA")
    try:
        valid = crl.is_signature_valid(issuer.public_key())  # type: ignore[arg-type]
        algorithm = crl.signature_hash_algorithm
        extensions = {e.oid: e for e in crl.extensions}
    except (TypeError, ValueError, UnsupportedAlgorithm, x509.DuplicateExtension):
        valid, algorithm, extensions = False, None, {}
    if not valid or isinstance(algorithm, hashes.SHA1 | hashes.MD5):
        raise RevocationError("signature", "the CRL's signature does not verify")
    known = {x509.CRLNumber.oid, x509.AuthorityKeyIdentifier.oid}
    if any(e.critical and e.oid not in known for e in extensions.values()):
        raise RevocationError("partial", "this CRL covers only part of the certificates")
    number = extensions.get(x509.CRLNumber.oid)
    if number is None or crl.next_update_utc is None:
        raise RevocationError("unnumbered", "this CRL has no number or no next update")
    if not 0 <= number.value.crl_number <= MAX_NUMBER:
        raise RevocationError("number", f"the CRL's number must be between 0 and {MAX_NUMBER}")
    return crl, number.value.crl_number


def import_crl(session: Session, ca: CertificateAuthority, *, actor: str, data: bytes) -> CRL:
    """Publish a CRL made in a ceremony, and mark the CAs it revokes.

    Args:
        session: The database session; the caller commits.
        ca: The CA that signed it.
        actor: Who imports it.
        data: The CRL, in PEM or DER.

    Returns:
        The CRL.

    Raises:
        RevocationError: If it is refused.
    """
    session.refresh(ca, with_for_update=True)
    if registration.served_by(session, ca):
        raise RevocationError("served", "a signer makes this CA's CRLs")
    crl, number = check_crl(data, x509.load_der_x509_certificate(ca.certificate))
    moment, next_update = now(), crl.next_update_utc
    if next_update is None or next_update <= moment:
        raise RevocationError("expired", "this CRL has expired")
    if crl.last_update_utc > moment + datetime.timedelta(minutes=5):
        raise RevocationError("future", "this CRL is not valid yet")
    last = latest_crl(session, ca)
    if last is not None and number <= last.number:
        raise RevocationError("older", f"CRL {last.number} is already here")
    listed = read_entries(crl)
    # A certificate is revoked for good: one that is missing was forgotten.
    kept = {entry.serial for entry in listed}
    if any(entry.serial not in kept for entry in entries(session, ca, last)):
        raise RevocationError("missing", "this CRL leaves out a revoked certificate")
    der = crl.public_bytes(serialization.Encoding.DER)
    found = CRL(
        authority_id=ca.id,
        number=number,
        this_update=crl.last_update_utc,
        next_update=next_update,
        entries=len(listed),
        entries_sha256=digest(listed),
        imported=True,
        crl=der,
        fingerprint=hashlib.sha256(der).digest(),
    )
    session.add(found)
    by_serial = {f"{entry.serial:x}": entry for entry in listed}
    revoked: list[CertificateAuthority] = []
    # A CA is revoked as soon as one of its certificates is: they share its key.
    earlier: dict[int, str] = dict(
        session.execute(
            select(EarlierCACertificate.authority_id, EarlierCACertificate.serial).where(
                EarlierCACertificate.issuer_id == ca.id,
                # One array, however many: a list of parameters stops at 65,535.
                EarlierCACertificate.serial
                == any_(bindparam("serials", list(by_serial), type_=ARRAY(Text))),
            )
        ).all()
    )
    for child in session.scalars(
        select(CertificateAuthority)
        .where(
            or_(CertificateAuthority.parent_id == ca.id, CertificateAuthority.id.in_(earlier)),
            CertificateAuthority.revoked_at.is_(None),
        )
        .order_by(CertificateAuthority.id)
        .with_for_update()
    ):
        mine = child.parent_id == ca.id and child.serial in by_serial
        serial = child.serial if mine else earlier.get(child.id)
        if serial is None or not (mine or by_serial[serial].reason in KEY_REASONS):
            continue
        child.revoked_at = by_serial[serial].date
        child.revocation_reason = by_serial[serial].reason
        # Its certificates from other issuers stay out of their CRLs, until
        # two CA administrators revoke it there (ADR 0040).
        child.revoked_through_id = ca.id
        revoked.extend([child, *_revoke_twins(session, child, through=ca)])
    session.flush()
    from aineca import dual  # noqa: PLC0415 - dual builds on this module

    dual.end_moves(session, revoked, actor=actor)
    # What it revoked brings in their other certificates: listed too, or refused.
    left_out = sorted(e.serial for e in entries(session, ca, last) if e.serial not in kept)
    if left_out:
        raise RevocationError(
            "same-key",
            "this CRL leaves out other certificates of a key it revokes: "
            + ", ".join(f"{serial:x}" for serial in left_out),
        )
    audit.record(
        session,
        actor=actor,
        action="crl.import",
        target=authorities.target(ca),
        details={
            "number": number,
            "sha256": found.fingerprint.hex(),
            "entries": found.entries,
            "next_update": next_update.isoformat(),
            "revoked": [found_ca.name for found_ca in revoked],
            # For its own issuer only (ADR 0040); before, for every issuer.
            "scope": "issuer",
        },
    )
    return found


def _twins(ca: CertificateAuthority) -> Any:
    """The other CAs with the same key, as a query: imported before one key meant one CA."""
    return select(CertificateAuthority).where(
        CertificateAuthority.public_key_sha256 == ca.public_key_sha256,
        CertificateAuthority.id != ca.id,
    )


def _revoke_twins(
    session: Session, ca: CertificateAuthority, *, through: CertificateAuthority | None = None
) -> list[CertificateAuthority]:
    """Revoke the other CAs with a revoked CA's key, when the key itself is condemned.

    Args:
        session: The database session.
        ca: The CA just revoked.
        through: The CA whose imported CRL revoked it, if so; else two CA
            administrators did, and so also for a twin that only an imported
            CRL revoked.

    Returns:
        Them.
    """
    names: list[CertificateAuthority] = []
    if ca.revocation_reason not in KEY_REASONS:
        return names
    pending: ColumnElement[bool] = CertificateAuthority.revoked_at.is_(None)
    if through is None:
        pending = or_(pending, CertificateAuthority.revoked_through_id.is_not(None))
    found = session.scalars(
        _twins(ca).where(pending).order_by(CertificateAuthority.id).with_for_update()
    )
    for twin in found:
        if twin.revoked_at is None:
            twin.revoked_at = ca.revoked_at
        twin.revocation_reason = ca.revocation_reason
        twin.revoked_through_id = through.id if through is not None else None
        names.append(twin)
    return names


def issuers(session: Session, ca: CertificateAuthority) -> list[CertificateAuthority]:
    """The CAs whose CRLs list a revoked CA: its issuer, and those of its earlier certificates.

    Args:
        session: The database session.
        ca: The CA.

    Returns:
        The issuers, each once.
    """
    same_key = [ca, *session.scalars(_twins(ca))]
    ids = set(
        session.scalars(
            select(EarlierCACertificate.issuer_id).where(
                EarlierCACertificate.authority_id.in_([found.id for found in same_key]),
                EarlierCACertificate.issuer_id.is_not(None),
            )
        )
    )
    ids |= {found.parent_id for found in same_key if found.parent_id is not None}
    query = select(CertificateAuthority).where(CertificateAuthority.id.in_(ids))
    return list(session.scalars(query.order_by(CertificateAuthority.id)))


def relisted(session: Session, ca: CertificateAuthority) -> bool:
    """Whether every issuer of a revoked CA lists it, on a record the signers accept.

    Args:
        session: The database session.
        ca: The revoked CA.

    Returns:
        False if two CA administrators may still revoke it where a signer serves an issuer.
    """
    from aineca import dual  # noqa: PLC0415 - dual builds on this module

    return ca.revoked_through_id is None and dual.has_revocation_record(session, ca)


def check_revocable(session: Session, ca: CertificateAuthority, reason: str) -> None:
    """Check that a CA can be revoked here, for this reason; lock its row.

    Args:
        session: The database session.
        ca: The CA.
        reason: One of :data:`CA_REASONS`.

    Raises:
        RevocationError: If it cannot be revoked here.
    """
    if reason not in CA_REASONS:
        raise RevocationError("reason", "choose a reason")
    session.refresh(ca, with_for_update=True)
    if ca.parent is None:
        raise RevocationError("root", "nobody can revoke a root: stop trusting it instead")
    # Revoked by a ceremony's CRL, it can still be revoked where a signer
    # lists it; so can a CA whose revocation the signers find no record of.
    if ca.revoked_at is not None and ca.revoked_through_id is None and relisted(session, ca):
        raise RevocationError("revoked", "this CA is revoked already")
    if not any(registration.served_by(session, issuer) for issuer in issuers(session, ca)):
        raise RevocationError("offline", "its issuer is offline: make the CRL in a ceremony")


def revoke_authority(
    session: Session,
    ca: CertificateAuthority,
    *,
    actor: str,
    reason: str,
    approval: Mapping[str, Any],
) -> list[CertificateAuthority]:
    """Revoke a CA whose issuer's key a signer serves, as two CA administrators decided.

    Only :func:`aineca.dual.approve` calls it (ADR 0040).

    Args:
        session: The database session; the caller commits, then calls
            :func:`announce` for each of its :func:`issuers`.
        ca: The CA.
        actor: Who approved it.
        reason: One of :data:`CA_REASONS`.
        approval: The proposal's number and who made it, for the audit chain.

    Returns:
        The other CAs with its key, revoked with it.

    Raises:
        RevocationError: If it cannot be revoked here.
    """
    check_revocable(session, ca, reason)
    if ca.revoked_at is None:
        ca.revoked_at = now()
    elif ca.revocation_reason in KEY_REASONS:
        # Revoked by a ceremony for its key: the other issuers say the same.
        reason = ca.revocation_reason
    ca.revocation_reason = reason
    ca.revoked_through_id = None
    twins = _revoke_twins(session, ca)
    session.flush()
    audit.record(
        session,
        actor=actor,
        action="ca.revoke",
        target=authorities.target(ca),
        details={
            "name": ca.name,
            "serial": ca.serial,
            "reason": reason,
            "issuer": ca.parent.name if ca.parent else None,
            "same_key": [twin.name for twin in twins],
            **approval,
        },
    )
    return twins


# Asking the signers -------------------------------------------------------------------


def ask(key_store: str, job: str, authority_id: int) -> bool:
    """Queue a publication job for a signer; safe to repeat.

    Args:
        key_store: The signer's key store.
        job: The job, such as :data:`CRL_JOB`.
        authority_id: The CA's number.

    Returns:
        Whether the queue took it. If not, the signer finds by itself what is
        to be done, within ten minutes.
    """
    try:
        get_queue(signer_queue(key_store)).enqueue(
            job, authority_id, job_timeout=600, result_ttl=3600, failure_ttl=86400
        )
    except RedisError:
        current_app.logger.exception("CA %d: the signer's queue is out of reach", authority_id)
        return False
    return True


def publish_now(session: Session, ca: CertificateAuthority, *, actor: str) -> bool:
    """Record that someone asks for a CA's CRL, commit, then ask its signer.

    Nothing is recorded when no signer serves the CA, or once it expired: the
    signer makes no more CRLs for it. A queue out of reach is recorded as a
    failure.

    Args:
        session: The database session; committed here, before the job is queued.
        ca: The CA.
        actor: Who asks.

    Returns:
        Whether a signer's queue took it.
    """
    if ca.expired or not registration.served_by(session, ca):
        return False
    audit.record(
        session,
        actor=actor,
        action="ca.publish",
        outcome="requested",
        target=authorities.target(ca),
    )
    session.commit()
    if announce(session, ca):
        return True
    audit.record(
        session,
        actor=actor,
        action="ca.publish",
        outcome="failed",
        target=authorities.target(ca),
    )
    session.commit()
    return False


def announce(session: Session, ca: CertificateAuthority) -> bool:
    """Have a CA's CRL and OCSP responses brought up to date.

    Args:
        session: The database session, committed.
        ca: The CA whose certificates changed.

    Returns:
        Whether the signer of its CRL was asked.
    """
    key_store = registration.served_by(session, ca)
    asked = bool(key_store) and ask(key_store, CRL_JOB, ca.id)
    if current_app.config["OCSP_KEYSTORE"] and not ca.is_root:
        ask(current_app.config["OCSP_KEYSTORE"], OCSP_JOB, ca.id)
    return asked


# OCSP ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Publication:
    """What is published about the certificates of a CA, for its page.

    Attributes:
        key_store: The key store whose signer makes its CRLs; empty if they
            are made in a ceremony.
        crl: Its CRL, if any.
        outdated: Whether its signer has a new CRL to make.
        responder: The OCSP key's certificate, if OCSP answers for it.
        valid: How many certificates are neither expired nor revoked.
        answered: How many of them OCSP answers about.
    """

    key_store: str
    crl: CRL | None
    outdated: bool
    responder: OCSPResponder | None
    valid: int
    answered: int


def publication(session: Session, ca: CertificateAuthority) -> Publication:
    """Look at what is published for a CA.

    Args:
        session: The database session.
        ca: The CA.

    Returns:
        Its CRL, and how far OCSP answers.
    """
    key_store, last, moment = registration.served_by(session, ca), latest_crl(session, ca), now()
    valid = select(func.count(Certificate.id)).where(
        Certificate.authority_id == ca.id,
        Certificate.not_after > moment,
        Certificate.revoked_at.is_(None),
    )
    answered = valid.join(OCSPResponse, OCSPResponse.certificate_id == Certificate.id).where(
        OCSPResponse.hash == "sha1",
        OCSPResponse.status == "good",
        OCSPResponse.next_update > moment,
    )
    return Publication(
        key_store=key_store,
        crl=last,
        outdated=bool(key_store) and not ca.expired and outdated(session, ca, last),
        responder=responder(session, ca),
        valid=session.scalar(valid) or 0,
        answered=session.scalar(answered) or 0,
    )


def responders(session: Session, ca: CertificateAuthority) -> list[OCSPResponder]:
    """The certificates by which a CA's OCSP responses are trusted now.

    Args:
        session: The database session.
        ca: The CA.

    Returns:
        The valid ones, the newest first.
    """
    moment = now()
    query = select(OCSPResponder).where(
        OCSPResponder.authority_id == ca.id,
        OCSPResponder.not_before <= moment,
        OCSPResponder.not_after > moment,
    )
    return list(session.scalars(query.order_by(OCSPResponder.id.desc())))


def responder(session: Session, ca: CertificateAuthority) -> OCSPResponder | None:
    """The newest of a CA's valid OCSP certificates.

    Args:
        session: The database session.
        ca: The CA.

    Returns:
        The certificate, or None if OCSP does not answer for the CA.
    """
    return next(iter(responders(session, ca)), None)


@functools.lru_cache(maxsize=256)
def issuer_hashes(certificate: bytes, name: str) -> tuple[bytes, bytes]:
    """The hashes by which an OCSP request names a CA.

    Args:
        certificate: The CA's certificate, in DER.
        name: A key of :data:`HASHES`.

    Returns:
        The hash of its name and that of its key.
    """
    ca = x509.load_der_x509_certificate(certificate)
    digest_of = hashes.Hash(HASHES[name])
    digest_of.update(ca.subject.public_bytes())
    # The key's hash covers its bits alone, which the library works out; the
    # request's other hash is that of the CA's own issuer.
    request = ocsp.OCSPRequestBuilder().add_certificate(ca, ca, HASHES[name]).build()
    return digest_of.finalize(), request.issuer_key_hash


@dataclass(frozen=True, slots=True)
class Answer:
    """What to send to an OCSP client.

    Attributes:
        body: The response, in DER.
        this_update: When it was signed; None for an error.
        next_update: Until when it may be used; None for an error.
    """

    body: bytes
    this_update: datetime.datetime | None = None
    next_update: datetime.datetime | None = None


def _failure(status: ocsp.OCSPResponseStatus) -> Answer:
    response = ocsp.OCSPResponseBuilder.build_unsuccessful(status)
    return Answer(response.public_bytes(serialization.Encoding.DER))


def answer(session: Session, body: bytes) -> Answer:
    """Answer an OCSP request with a response signed beforehand (RFC 5019).

    Args:
        session: The database session.
        body: The request, in DER.

    Returns:
        The response. A certificate AINECA did not issue gets
        ``unauthorized``, and one whose response is not ready, or no longer
        true, ``tryLater``.
    """
    try:
        request = ocsp.load_der_ocsp_request(body)
        algorithm = request.hash_algorithm.name
    except (ValueError, NotImplementedError):
        return _failure(ocsp.OCSPResponseStatus.MALFORMED_REQUEST)
    except UnsupportedAlgorithm:
        return _failure(ocsp.OCSPResponseStatus.UNAUTHORIZED)
    if algorithm not in HASHES:
        return _failure(ocsp.OCSPResponseStatus.UNAUTHORIZED)
    wanted = (request.issuer_name_hash, request.issuer_key_hash)
    # One query: the certificates with this serial number, few, each with its
    # CA's certificate and the response ready for it.
    rows = session.execute(
        select(Certificate.revoked_at, CertificateAuthority.certificate, OCSPResponse)
        .join(CertificateAuthority, CertificateAuthority.id == Certificate.authority_id)
        .outerjoin(
            OCSPResponse,
            (OCSPResponse.certificate_id == Certificate.id) & (OCSPResponse.hash == algorithm),
        )
        .where(Certificate.serial == f"{request.serial_number:x}")
        .order_by(Certificate.id)
    )
    found = next((row for row in rows if issuer_hashes(row[1], algorithm) == wanted), None)
    if found is None:
        return _failure(ocsp.OCSPResponseStatus.UNAUTHORIZED)
    ready: OCSPResponse | None = found[2]
    revoked = found[0] is not None
    if (
        ready is None
        or ready.next_update <= now()
        # Never say "good" of a certificate just revoked.
        or (ready.status == "revoked") != revoked
    ):
        return _failure(ocsp.OCSPResponseStatus.TRY_LATER)
    return Answer(ready.response, ready.this_update, ready.next_update)
