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
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Final

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7
from sqlalchemy import select
from sqlalchemy.orm import Session

from aineca import audit
from aineca.cryptofloor import key_algorithm
from aineca.models.pki import CertificateAuthority, ProfileVersion
from aineca.profiles import NAME

MAX_CERTIFICATE: Final = 64 * 1024
_DIGESTS: Final = (hashes.SHA256, hashes.SHA384, hashes.SHA512)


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
    """The CAs a profile can choose: subordinate and not expired.

    Args:
        session: The database session.

    Returns:
        The CAs.
    """
    return [ca for ca in list_all(session) if not ca.is_root and not ca.expired]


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
        if b"-----BEGIN" in data:
            found = x509.load_pem_x509_certificates(data)
            if len(found) != 1:
                raise AuthorityError("several", "import one certificate at a time, the root first")
            return found[0]
        return x509.load_der_x509_certificate(data)
    except AuthorityError:
        raise
    except ValueError:
        raise AuthorityError("unreadable", "this is not a certificate in PEM or DER") from None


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
    try:
        algorithm = key_algorithm(certificate.public_key())
        digest = certificate.signature_hash_algorithm
    except ValueError as exc:
        raise AuthorityError("floor", f"the CA's key is refused: {exc}") from None
    # ML-DSA has no separate digest.
    if digest is not None and not isinstance(digest, _DIGESTS):
        raise AuthorityError("floor", f"the certificate is signed with {digest.name}")
    if certificate.not_valid_after_utc <= datetime.datetime.now(datetime.UTC):
        raise AuthorityError("expired", "this certificate has expired")
    return algorithm.value, constraints.path_length


def _signed_by(certificate: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        certificate.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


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
        if _signed_by(certificate, certificate):
            return None
        raise AuthorityError("signature", "the certificate's signature does not verify")
    issuer = certificate.issuer.rfc4514_string()
    for ca in session.scalars(
        select(CertificateAuthority)
        .where(CertificateAuthority.subject == issuer)
        .with_for_update(read=True)
    ):
        if _signed_by(certificate, x509.load_der_x509_certificate(ca.certificate)):
            if ca.path_length == 0:
                raise AuthorityError("path-length", "its issuer may not certify CAs")
            return ca
    raise AuthorityError("issuer", f"import its issuer first: {issuer}")


def import_certificate(
    session: Session, *, actor: str, name: str, data: bytes, expected_sha256: str = ""
) -> CertificateAuthority:
    """Add a CA from its certificate, and record it in the audit chain.

    Args:
        session: The database session; the caller commits.
        actor: Who imports it.
        name: The name AINECA will use; never changes.
        data: The certificate, in PEM or DER.
        expected_sha256: The fingerprint in the ceremony record, if given.

    Returns:
        The CA.

    Raises:
        AuthorityError: If the name or the certificate is refused.
    """
    name = name.strip()
    if not NAME.fullmatch(name):
        raise AuthorityError("name", "invalid CA name")
    certificate = load(data)
    der = certificate.public_bytes(serialization.Encoding.DER)
    fingerprint = hashlib.sha256(der).digest()
    expected = "".join(expected_sha256.split()).replace(":", "").lower()
    if expected and expected != fingerprint.hex():
        raise AuthorityError(
            "fingerprint", f"the certificate's fingerprint is {fingerprint.hex()}, not this one"
        )
    algorithm, path_length = _check_ca(certificate)
    if find(session, name) is not None:
        raise AuthorityError("exists", "this name is taken")
    known = session.scalars(
        select(CertificateAuthority).where(CertificateAuthority.fingerprint == fingerprint)
    ).first()
    if known is not None:
        raise AuthorityError("known", f"this CA is already here, as {known.name}")
    parent = _parent(session, certificate)
    spki = certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    ca = CertificateAuthority(
        name=name,
        parent_id=parent.id if parent else None,
        certificate=der,
        fingerprint=fingerprint,
        public_key_sha256=hashlib.sha256(spki).digest(),
        subject=certificate.subject.rfc4514_string(),
        serial=f"{certificate.serial_number:x}",
        algorithm=algorithm,
        path_length=path_length,
        not_before=certificate.not_valid_before_utc,
        not_after=certificate.not_valid_after_utc,
    )
    if parent is not None and parent.hierarchy != ca.hierarchy:
        raise AuthorityError("hierarchy", "a CA never certifies a key of the other hierarchy")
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


def remove(session: Session, ca: CertificateAuthority, *, actor: str) -> None:
    """Forget a CA imported by mistake. Its key and certificate are untouched.

    Args:
        session: The database session; the caller commits.
        ca: The CA.
        actor: Who removes it.

    Raises:
        AuthorityError: If another CA or any version of a profile needs it.
    """
    session.refresh(ca, with_for_update=True)
    child = select(CertificateAuthority.id).where(CertificateAuthority.parent_id == ca.id)
    named = select(ProfileVersion.id).where(
        ProfileVersion.content["authorities"][ca.hierarchy].astext == ca.name
    )
    if session.scalars(child.limit(1)).first() or session.scalars(named.limit(1)).first():
        raise AuthorityError("in-use", "a CA or a profile version uses it")
    audit.record(
        session,
        actor=actor,
        action="ca.remove",
        target=target(ca),
        details={"name": ca.name, "sha256": ca.fingerprint.hex()},
    )
    session.delete(ca)
    session.flush()
