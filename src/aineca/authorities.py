# SPDX-License-Identifier: GPL-3.0-or-later
"""The CAs that AINECA knows, from their certificates (ADR 0029).

A CA is created in a key ceremony (ADR 0025); its certificate is then
imported here, from the root down. Every import is checked as a relying party
would: signature, issuer, CA extensions, crypto floor. Nothing here sees a
private key.
"""

from __future__ import annotations

import datetime
import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Final

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aineca import audit, readx509
from aineca.cryptofloor import hierarchy, key_algorithm
from aineca.models.pki import CertificateAuthority, EarlierCACertificate, ProfileVersion
from aineca.models.ra import SignerKey
from aineca.models.status import CRL
from aineca.profiles import NAME

MAX_CERTIFICATE: Final = 64 * 1024
_DIGESTS: Final = (hashes.SHA256, hashes.SHA384, hashes.SHA512)
_SHA256: Final = re.compile(r"[0-9a-f]{64}")
# How long a signer's word that it holds a key counts, as for taking requests
# (registration.EXPECTED_BACK, which imports this module).
HELD_LATELY: Final = datetime.timedelta(days=7)


class AuthorityError(ValueError):
    """Raised for a CA that is refused; ``code`` names the reason."""

    def __init__(self, code: str, message: str) -> None:
        """Create the error.

        Args:
            code: A short reason, such as ``not-a-ca``.
            message: The explanation, in English.
        """
        super().__init__(message)
        self.code = code


@dataclass
class Tree:
    """A CA and the CAs it certified."""

    ca: CertificateAuthority
    children: list[Tree] = field(default_factory=list)

    def walk(self) -> Iterator[CertificateAuthority]:
        """Every CA of the tree, each after its parent."""
        yield self.ca
        for child in self.children:
            yield from child.walk()


def target(ca: CertificateAuthority) -> str:
    """The audit target naming a CA, as the ceremonies name it.

    Args:
        ca: The CA.

    Returns:
        ``ca:<subject>``.
    """
    return f"ca:{ca.subject}"


def find(session: Session, name: str) -> CertificateAuthority | None:
    """The CA with this name.

    Args:
        session: The database session.
        name: The name given at import.

    Returns:
        The CA, or None.
    """
    return session.scalars(
        select(CertificateAuthority).where(CertificateAuthority.name == name)
    ).first()


def trees(session: Session) -> list[Tree]:
    """The certification trees, one per root.

    Args:
        session: The database session.

    Returns:
        The trees: classical hierarchies first, then by name.
    """
    everyone = session.scalars(
        select(CertificateAuthority).order_by(CertificateAuthority.name)
    ).all()
    nodes = {ca.id: Tree(ca) for ca in everyone}
    for node in nodes.values():
        if node.ca.parent_id is not None:
            nodes[node.ca.parent_id].children.append(node)
    roots = [node for node in nodes.values() if node.ca.is_root]
    return sorted(roots, key=lambda node: (node.ca.hierarchy, node.ca.name))


def list_all(session: Session) -> list[CertificateAuthority]:
    """Every CA, each after its parent.

    Args:
        session: The database session.

    Returns:
        The CAs: classical hierarchies first, then by name.
    """
    return [ca for tree in trees(session) for ca in tree.walk()]


def chain(ca: CertificateAuthority) -> list[bytes]:
    """The certificates from a CA up to its root, both included.

    Args:
        ca: The CA.

    Returns:
        Certificates in DER, the root last.
    """
    found = [ca.certificate]
    while ca.parent is not None:
        ca = ca.parent
        found.append(ca.certificate)
    return found


def bundle(ders: list[bytes]) -> bytes:
    """Put certificates in one DER file.

    DER holds a single object, so several certificates go into an unsigned
    PKCS#7 container (``.p7b``), which has no order.

    Args:
        ders: Certificates in DER.

    Returns:
        The container, in DER.
    """
    return pkcs7.serialize_certificates(
        [x509.load_der_x509_certificate(der) for der in ders], serialization.Encoding.DER
    )


def issuing(session: Session) -> list[CertificateAuthority]:
    """The CAs a profile can choose: subordinate, not expired nor revoked.

    Args:
        session: The database session.

    Returns:
        The CAs.
    """
    return [ca for ca in list_all(session) if not (ca.is_root or ca.expired or ca.distrusted)]


def load(data: bytes) -> x509.Certificate:
    """Read one certificate, in PEM or DER.

    Args:
        data: The file.

    Returns:
        The certificate.

    Raises:
        AuthorityError: If it is not exactly one certificate.
    """
    if b"PRIVATE KEY-----" in data:
        raise AuthorityError("private-key", "this file holds a private key")
    try:
        found = readx509.certificates(data)
    except readx509.UnreadableError:
        raise AuthorityError("unreadable", "this is not a certificate in PEM or DER") from None
    if len(found) != 1:
        raise AuthorityError("several", "import one certificate at a time, the root first")
    return found[0]


def _key_sha256(certificate: x509.Certificate) -> bytes:
    spki = certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(spki).digest()


def _check_ca(certificate: x509.Certificate) -> tuple[str, int | None]:
    """Check that a certificate is a CA's, valid, and on the crypto floor.

    Args:
        certificate: The certificate.

    Returns:
        Its key's algorithm and its path length.

    Raises:
        AuthorityError: If it is not.
    """
    try:
        extensions = certificate.extensions
        constraints = extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = extensions.get_extension_for_class(x509.KeyUsage).value
        extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError):
        raise AuthorityError("not-a-ca", "this is not a CA certificate") from None
    if not constraints.ca or not usage.key_cert_sign or not certificate.subject.rdns:
        raise AuthorityError("not-a-ca", "this is not a CA certificate")
    # AINECA makes a CRL for every CA it knows.
    if not usage.crl_sign:
        raise AuthorityError("crl-sign", "this CA may not sign CRLs")
    # A relying party refuses a certificate with a critical extension it does not know.
    for extension in extensions:
        if extension.critical and isinstance(extension.value, x509.UnrecognizedExtension):
            raise AuthorityError(
                "critical", f"unknown critical extension {extension.oid.dotted_string}"
            )
    if not (readx509.shows_as_is(certificate.subject) and readx509.shows_as_is(certificate.issuer)):
        raise AuthorityError("hidden", "the CA's name holds control or invisible characters")
    try:
        algorithm = key_algorithm(certificate.public_key())
        digest = certificate.signature_hash_algorithm
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise AuthorityError("floor", f"the CA's key is refused: {exc}") from None
    # ML-DSA has no separate digest.
    if digest is not None and not isinstance(digest, _DIGESTS):
        raise AuthorityError("floor", f"the certificate is signed with {digest.name}")
    if certificate.not_valid_after_utc <= datetime.datetime.now(datetime.UTC):
        raise AuthorityError("expired", "this certificate has expired")
    return algorithm.value, constraints.path_length


def _parent(session: Session, certificate: x509.Certificate) -> CertificateAuthority | None:
    """Find the CA that signed a certificate.

    Args:
        session: The database session.
        certificate: The certificate.

    Returns:
        The issuer, or None if the certificate is self-signed.

    Raises:
        AuthorityError: If the issuer is unknown or may not certify a CA.
    """
    if certificate.subject == certificate.issuer:
        if readx509.is_issued_by(certificate, certificate):
            return None
        raise AuthorityError("signature", "the certificate's signature does not verify")
    issuer = certificate.issuer.rfc4514_string()
    for ca in session.scalars(
        select(CertificateAuthority)
        .where(CertificateAuthority.subject == issuer)
        .with_for_update(read=True)
    ):
        if readx509.is_issued_by(certificate, x509.load_der_x509_certificate(ca.certificate)):
            return ca
    raise AuthorityError("issuer", f"import its issuer first: {issuer}")


def _check_place(
    session: Session,
    certificate: x509.Certificate,
    parent: CertificateAuthority | None,
    *,
    below: int = 0,
) -> None:
    """Check the path from a CA certificate up to its root, as RFC 5280 does.

    Args:
        session: The database session.
        certificate: The CA's certificate.
        parent: Its issuer, None for a root.
        below: How many levels of CAs are already below this CA.

    Raises:
        AuthorityError: If a CA above it is revoked or expired, may not
            certify that many levels, or holds a key of the other hierarchy.
    """
    if parent is None:
        return
    algorithm = key_algorithm(certificate.public_key())
    if parent.hierarchy != hierarchy(algorithm):
        raise AuthorityError("hierarchy", "a CA never certifies a key of the other hierarchy")
    above: CertificateAuthority | None = parent
    levels = 1 + below
    while above is not None:
        session.refresh(above, with_for_update={"read": True})
        if above.revoked_at is not None:
            raise AuthorityError("issuer-revoked", f"{above.name}, above this CA, is revoked")
        if above.expired:
            raise AuthorityError("issuer-expired", f"{above.name}, above this CA, has expired")
        if above.path_length is not None and above.path_length < levels:
            raise AuthorityError(
                "path-length", f"{above.name} may not certify {levels} levels of CAs below it"
            )
        above, levels = above.parent, levels + 1


def _check_key_unknown(session: Session, certificate: x509.Certificate) -> None:
    """Refuse a key that another CA has: a CA is its key, whatever its certificate.

    Args:
        session: The database session.
        certificate: The certificate.

    Raises:
        AuthorityError: If a CA has this key already.
    """
    key = _key_sha256(certificate)
    # Two imports of the same key wait for each other until the commit.
    session.execute(select(func.pg_advisory_xact_lock(int.from_bytes(key[:8], signed=True))))
    known = session.scalars(
        select(CertificateAuthority).where(CertificateAuthority.public_key_sha256 == key)
    ).first()
    if known is not None:
        raise AuthorityError(
            "known-key", f"this key is already here, as {known.name}: update that CA instead"
        )


def _read(data: bytes, expected_sha256: str) -> tuple[x509.Certificate, bytes]:
    """Read a certificate and compare it with the ceremony record.

    Args:
        data: The certificate, in PEM or DER.
        expected_sha256: The fingerprint in the ceremony record, if given.

    Returns:
        The certificate and its fingerprint.

    Raises:
        AuthorityError: If it is not a certificate, or is another one.
    """
    certificate = load(data)
    fingerprint = certificate.fingerprint(hashes.SHA256())
    expected = _expected(expected_sha256)
    if expected and expected != fingerprint.hex():
        raise AuthorityError(
            "fingerprint", f"the certificate's fingerprint is {fingerprint.hex()}, not this one"
        )
    return certificate, fingerprint


def _expected(value: str) -> str:
    """A fingerprint as typed: hexadecimal, with or without colons and spaces.

    Raises:
        AuthorityError: If something was typed that is not a SHA-256.
    """
    if not "".join(value.split()):
        return ""
    found = "".join(value.split()).replace(":", "").lower()
    if not _SHA256.fullmatch(found):
        raise AuthorityError("fingerprint", "a SHA-256 has 64 hexadecimal digits")
    return found


def _check_new(session: Session, fingerprint: bytes) -> None:
    known = session.scalars(
        select(CertificateAuthority).where(CertificateAuthority.fingerprint == fingerprint)
    ).first()
    if known is None:
        known = session.scalars(
            select(CertificateAuthority)
            .join(
                EarlierCACertificate, EarlierCACertificate.authority_id == CertificateAuthority.id
            )
            .where(EarlierCACertificate.fingerprint == fingerprint)
        ).first()
    if known is not None:
        raise AuthorityError("known", f"this certificate is already here, as {known.name}")


def _check_not_revoked(
    session: Session, parent: CertificateAuthority | None, certificate: x509.Certificate
) -> None:
    """Refuse a certificate that its issuer's CRL lists."""
    if parent is None:
        return
    query = select(CRL.crl).where(CRL.authority_id == parent.id).order_by(CRL.number.desc())
    last = session.scalars(query.limit(1)).first()
    if last is not None:
        crl = x509.load_der_x509_crl(last)
        if crl.get_revoked_certificate_by_serial_number(certificate.serial_number) is not None:
            raise AuthorityError("revoked", "its issuer revoked this CA")


def _check_record(
    session: Session,
    certificate: x509.Certificate,
    parent: CertificateAuthority | None,
    expected_sha256: str,
) -> None:
    """Ask for the ceremony record's fingerprint when the issuer is not here.

    A certificate signed by a key that no signer of this instance holds, such
    as an offline root's, comes from another machine: only the fingerprint
    written down at its ceremony proves it is the one signed there (ADR 0039).

    Raises:
        AuthorityError: If no fingerprint was given for such a certificate.
    """
    if _expected(expected_sha256):
        return  # compared already, by _read()
    signer = parent.public_key_sha256 if parent is not None else _key_sha256(certificate)
    # Held now: a signer that has not listed its keys for a week, as one whose
    # key went offline, is not taken at its old word.
    held = session.scalars(
        select(SignerKey.key_store)
        .where(
            SignerKey.public_key_sha256 == signer,
            SignerKey.registered > func.now() - HELD_LATELY,
        )
        .limit(1)
    ).first()
    if held is None:
        raise AuthorityError(
            "fingerprint-needed",
            "no signer here holds the key that signed it: give the certificate's SHA-256 "
            "from the ceremony record",
        )


def import_certificate(
    session: Session, *, actor: str, name: str, data: bytes, expected_sha256: str = ""
) -> CertificateAuthority:
    """Add a CA from its certificate, and record it in the audit chain.

    Args:
        session: The database session; the caller commits.
        actor: Who imports it.
        name: The name AINECA will use; never changes.
        data: The certificate, in PEM or DER.
        expected_sha256: The fingerprint in the ceremony record; needed
            when no signer here holds the issuer's key.

    Returns:
        The CA.

    Raises:
        AuthorityError: If the name or the certificate is refused.
    """
    name = name.strip()
    if not NAME.fullmatch(name):
        raise AuthorityError("name", "invalid CA name")
    certificate, fingerprint = _read(data, expected_sha256)
    algorithm, path_length = _check_ca(certificate)
    if find(session, name) is not None:
        raise AuthorityError("exists", "this name is taken")
    _check_new(session, fingerprint)
    _check_key_unknown(session, certificate)
    parent = _parent(session, certificate)
    _check_record(session, certificate, parent, expected_sha256)
    _check_place(session, certificate, parent)
    _check_not_revoked(session, parent, certificate)
    ca = CertificateAuthority(
        name=name,
        parent_id=parent.id if parent else None,
        certificate=certificate.public_bytes(serialization.Encoding.DER),
        fingerprint=fingerprint,
        public_key_sha256=_key_sha256(certificate),
        subject=certificate.subject.rfc4514_string(),
        serial=f"{certificate.serial_number:x}",
        algorithm=algorithm,
        path_length=path_length,
        not_before=certificate.not_valid_before_utc,
        not_after=certificate.not_valid_after_utc,
    )
    session.add(ca)
    session.flush()
    audit.record(
        session,
        actor=actor,
        action="ca.import",
        target=target(ca),
        details={
            "name": ca.name,
            "sha256": fingerprint.hex(),
            "serial": ca.serial,
            "algorithm": ca.algorithm,
            "issuer": parent.name if parent else "",
        },
    )
    return ca


def _levels_below(session: Session, ca: CertificateAuthority) -> int:
    children = session.scalars(
        select(CertificateAuthority).where(CertificateAuthority.parent_id == ca.id)
    ).all()
    return max((1 + _levels_below(session, child) for child in children), default=0)


def _check_same_ca(ca: CertificateAuthority, certificate: x509.Certificate) -> None:
    """Check that a certificate is for the same CA as the one in place.

    The certificates it issued name it by its subject and its key identifier,
    and are verified with its key: all three must stay.

    Args:
        ca: The CA.
        certificate: The new certificate.

    Raises:
        AuthorityError: If it is not.
    """
    present = x509.load_der_x509_certificate(ca.certificate)
    if _key_sha256(certificate) != ca.public_key_sha256:
        raise AuthorityError("other-key", "this certificate is for another key")
    # Byte for byte: programs match the issuer of what it signed that way.
    if certificate.subject.public_bytes() != present.subject.public_bytes():
        raise AuthorityError("other-subject", f"this CA's name is {ca.subject}, encoded as before")
    identifiers = [
        c.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        for c in (present, certificate)
    ]
    if identifiers[0] != identifiers[1]:
        raise AuthorityError("identifier", "its key identifier is not the same")
    if certificate.not_valid_before_utc < ca.not_before:
        raise AuthorityError("older", "this certificate is older than the one in place")


@dataclass(frozen=True)
class Update:
    """A CA's new certificate, checked, and where it puts the CA."""

    certificate: x509.Certificate
    fingerprint: bytes
    parent: CertificateAuthority | None
    path_length: int | None

    def moves(self, ca: CertificateAuthority) -> bool:
        """Whether it gives the CA another issuer."""
        return (self.parent.id if self.parent else None) != ca.parent_id


def update_certificate(
    session: Session,
    ca: CertificateAuthority,
    *,
    actor: str,
    data: bytes,
    expected_sha256: str = "",
    approved: bool = False,
) -> None:
    """Replace a CA's certificate by a newer one, for the same key and name.

    What the CA issued stays valid, and its profiles go on. So does the
    certificate replaced, until it expires: it is kept, and revoking the CA
    revokes it too. A CA with a new key is another CA: import it under
    another name. Another issuer changes the CA's chain of trust: two CA
    administrators decide it (ADR 0040).

    Args:
        session: The database session; the caller commits.
        ca: The CA.
        actor: Who does it.
        data: The new certificate, in PEM or DER.
        expected_sha256: The fingerprint in the ceremony record; needed
            when no signer here holds the issuer's key.
        approved: Whether a second CA administrator approved another issuer.

    Raises:
        AuthorityError: If the certificate is refused; with the code
            ``needs-second`` if it gives the CA another issuer, unapproved.
    """
    update = check_update(session, ca, data=data, expected_sha256=expected_sha256)
    if update.moves(ca) and not approved:
        raise AuthorityError("needs-second", "a second CA administrator approves another issuer")
    _replace(session, ca, update, actor=actor)


def check_update(
    session: Session, ca: CertificateAuthority, *, data: bytes, expected_sha256: str = ""
) -> Update:
    """Check a CA's new certificate, and lock the CA, without changing it.

    Args:
        session: The database session.
        ca: The CA.
        data: The new certificate, in PEM or DER.
        expected_sha256: The fingerprint in the ceremony record; needed
            when no signer here holds the issuer's key.

    Returns:
        The certificate, checked.

    Raises:
        AuthorityError: If the certificate is refused.
    """
    session.refresh(ca, with_for_update=True)
    if ca.revoked_at is not None:
        raise AuthorityError("revoked", "this CA is revoked: make another one, with a new key")
    certificate, fingerprint = _read(data, expected_sha256)
    _algorithm, path_length = _check_ca(certificate)
    _check_new(session, fingerprint)
    _check_same_ca(ca, certificate)
    parent = _parent(session, certificate)
    _check_record(session, certificate, parent, expected_sha256)
    if (parent is None) != ca.is_root:
        raise AuthorityError("kind", "a root stays a root, and a subordinate CA subordinate")
    _check_not_revoked(session, parent, certificate)
    above = parent
    while above is not None:
        if above.id == ca.id:
            raise AuthorityError("loop", "this CA is above its new issuer")
        above = above.parent
    below = _levels_below(session, ca)
    if path_length is not None and path_length < below:
        raise AuthorityError("too-short", "this certificate does not allow the CAs below this one")
    _check_place(session, certificate, parent, below=below)
    return Update(certificate, fingerprint, parent, path_length)


def _replace(session: Session, ca: CertificateAuthority, update: Update, *, actor: str) -> None:
    """Put a checked certificate in place of a CA's, keeping the one replaced."""
    certificate, fingerprint = update.certificate, update.fingerprint
    parent, path_length = update.parent, update.path_length
    before = _summary(ca)
    session.add(
        EarlierCACertificate(
            authority_id=ca.id,
            issuer_id=ca.parent_id,
            certificate=ca.certificate,
            fingerprint=ca.fingerprint,
            serial=ca.serial,
            not_after=ca.not_after,
        )
    )
    ca.parent_id = parent.id if parent else None
    ca.certificate = certificate.public_bytes(serialization.Encoding.DER)
    ca.fingerprint = fingerprint
    ca.serial = f"{certificate.serial_number:x}"
    ca.path_length = path_length
    ca.not_before = certificate.not_valid_before_utc
    ca.not_after = certificate.not_valid_after_utc
    session.flush()
    session.expire(ca, ["parent"])
    audit.record(
        session,
        actor=actor,
        action="ca.update",
        target=target(ca),
        details={"name": ca.name, "before": before, "after": _summary(ca)},
    )


def _summary(ca: CertificateAuthority) -> dict[str, str]:
    """What the audit log says of a CA's certificate, which is kept nowhere else.

    Args:
        ca: The CA.

    Returns:
        The certificate, its issuer and what identifies it.
    """
    der = x509.load_der_x509_certificate(ca.certificate)
    return {
        "sha256": ca.fingerprint.hex(),
        "serial": ca.serial,
        "issuer": ca.parent.name if ca.parent else "",
        "not_after": ca.not_after.isoformat(),
        "certificate": der.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    }


def remove(session: Session, ca: CertificateAuthority, *, actor: str) -> None:
    """Forget a CA imported by mistake. Its key and certificate are untouched.

    Args:
        session: The database session; the caller commits.
        ca: The CA.
        actor: Who removes it.

    Raises:
        AuthorityError: If another CA or any version of a profile needs it, if
            it is revoked, has earlier certificates, or a signer ever held its key.
    """
    session.refresh(ca, with_for_update=True)
    if ca.revoked_at is not None:
        raise AuthorityError("kept", "a revoked CA is kept, so that its revocation stays known")
    child = select(CertificateAuthority.id).where(CertificateAuthority.parent_id == ca.id)
    named = select(ProfileVersion.id).where(
        ProfileVersion.content["authorities"][ca.hierarchy].astext == ca.name
    )
    # The certificates it issued before an update stay listed in its CRLs,
    # and its own earlier ones stay revocable.
    signed = select(EarlierCACertificate.id).where(EarlierCACertificate.issuer_id == ca.id)
    earlier = select(EarlierCACertificate.id).where(EarlierCACertificate.authority_id == ca.id)
    if any(session.scalars(q.limit(1)).first() for q in (child, named, signed)):
        raise AuthorityError("in-use", "a CA or a profile version uses it")
    if session.scalars(earlier.limit(1)).first() is not None:
        raise AuthorityError("earlier", "its earlier certificates stay revocable: it is kept")
    # Imported again, it could take another issuer with one CA administrator.
    served = select(SignerKey.key_store).where(SignerKey.public_key_sha256 == ca.public_key_sha256)
    made = select(CRL.id).where(CRL.authority_id == ca.id, CRL.imported.is_(False))
    if any(session.scalars(q.limit(1)).first() is not None for q in (served, made)):
        raise AuthorityError("served", "a signer holds its key: it was not imported by mistake")
    audit.record(
        session,
        actor=actor,
        action="ca.remove",
        target=target(ca),
        details={"name": ca.name, "sha256": ca.fingerprint.hex()},
    )
    session.delete(ca)
    session.flush()
