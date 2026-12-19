# SPDX-License-Identifier: GPL-3.0-or-later
"""Registering a client certificate: proof that the account holds its key (ADR 0027).

The account page starts a proof and shows a code once. The certificate's
holder then proves the key in one of two ways:

- over the mTLS listener, by sending the code with the certificate: the TLS
  handshake proves the key;
- on the account page, by uploading the certificate with a signature of
  :func:`statement`, made with its key.

A code is good for ten minutes, for the account that asked for it, and is
deleted once a certificate is registered with it.
"""

from __future__ import annotations

import datetime
import hashlib
import re
import secrets
from typing import Final

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, padding, rsa
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aineca import audit
from aineca.audit import chain, personal
from aineca.auth import accounts, mtls
from aineca.models.auth import CertificateChallenge, ClientCertificate, User
from aineca.models.ra import Certificate

LIFETIME: Final = datetime.timedelta(minutes=10)
# What the code looks like: URL-safe base64 of 24 random bytes.
CODE_LENGTH: Final = 32
_CODE: Final = re.compile(r"[A-Za-z0-9_-]{32}")
# The largest signature accepted: ML-DSA-87 signs in 4,627 bytes.
MAX_SIGNATURE: Final = 8 * 1024


class ProofError(ValueError):
    """A certificate cannot be registered; ``code`` says why."""

    def __init__(self, code: str) -> None:
        """Create the error.

        Args:
            code: ``code`` (unknown, used or expired), ``signature``,
                ``unreadable``, ``not-valid`` (out of its dates, or revoked)
                or ``taken``.
        """
        super().__init__(code)
        self.code = code


def _hash(code: str) -> bytes:
    return hashlib.sha256(code.encode()).digest()


def start(session: Session, user: User) -> str:
    """Start a proof for an account, replacing any it had; the caller commits.

    Args:
        session: The database session.
        user: The account.

    Returns:
        The code, to show once.
    """
    # Held while it is replaced: two clicks at once wait for each other.
    session.execute(select(User.id).where(User.id == user.id).with_for_update())
    session.execute(delete(CertificateChallenge).where(CertificateChallenge.user_id == user.id))
    code = secrets.token_urlsafe(24)
    session.add(
        CertificateChallenge(user_id=user.id, code_hash=_hash(code), expires=chain.now() + LIFETIME)
    )
    return code


def statement(code: str) -> bytes:
    """The bytes to sign with the certificate's key, on the account page.

    Args:
        code: The proof's code.

    Returns:
        The statement, without a line end.
    """
    return f"aineca client certificate {code}".encode()


def is_code(text: str) -> bool:
    """Tell whether a text has the shape of a code; nothing else is ever looked up.

    Args:
        text: What was sent.

    Returns:
        ``True`` for 32 URL-safe base64 characters.
    """
    return _CODE.fullmatch(text) is not None


def pending(session: Session, user: User, code: str) -> datetime.datetime | None:
    """When an account's code expires, if it is still good.

    Args:
        session: The database session.
        user: The account.
        code: The code.

    Returns:
        Its expiry, or None if it is not this account's pending code.
    """
    if not is_code(code):
        return None
    found = session.scalars(
        select(CertificateChallenge).where(
            CertificateChallenge.code_hash == _hash(code),
            CertificateChallenge.user_id == user.id,
            CertificateChallenge.expires >= chain.now(),
        )
    ).first()
    return found.expires if found else None


def _take(session: Session, code: str, user: User | None) -> User:
    """Use a code: it is deleted with this transaction, if the caller commits it.

    Raises:
        ProofError: ``code`` if it is unknown, expired, or another account's.
    """
    if not is_code(code):
        raise ProofError("code")
    found = session.scalars(
        select(CertificateChallenge)
        .where(CertificateChallenge.code_hash == _hash(code))
        .with_for_update()
    ).first()
    if found is None or (user is not None and found.user_id != user.id):
        raise ProofError("code")
    session.delete(found)
    owner = session.get(User, found.user_id)
    if found.expires < chain.now() or owner is None or not owner.active:
        raise ProofError("code")
    return owner


def _verify(certificate: x509.Certificate, signature: bytes, data: bytes) -> None:
    """Check a signature made with the certificate's key.

    ECDSA and RSA (PKCS #1 v1.5) sign a SHA-256 digest, as ``openssl dgst
    -sha256 -sign`` does; EdDSA and ML-DSA sign the bytes themselves, as
    ``openssl pkeyutl -sign -rawin`` does.

    Raises:
        ProofError: ``signature`` if it does not verify.
    """
    try:
        key = certificate.public_key()
    except (ValueError, UnsupportedAlgorithm):
        raise ProofError("signature") from None
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        elif isinstance(key, rsa.RSAPublicKey):
            _verify_rsa(key, signature, data)
        elif isinstance(
            key,
            ed25519.Ed25519PublicKey
            | ed448.Ed448PublicKey
            | mldsa.MLDSA44PublicKey
            | mldsa.MLDSA65PublicKey
            | mldsa.MLDSA87PublicKey,
        ):
            key.verify(signature, data)
        else:
            raise ProofError("signature")
    except (InvalidSignature, ValueError):
        raise ProofError("signature") from None


def _verify_rsa(key: rsa.RSAPublicKey, signature: bytes, data: bytes) -> None:
    """PKCS #1 v1.5, or PSS for an RSA-PSS key, as ``openssl dgst`` signs with each."""
    try:
        key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.AUTO)
        key.verify(signature, data, pss, hashes.SHA256())


def _register(
    session: Session, user: User, cert: mtls.ClientCert, *, actor: str, proof: str
) -> ClientCertificate:
    if not cert.valid_now():
        raise ProofError("not-valid")
    issued = session.scalars(
        select(Certificate).where(Certificate.fingerprint == cert.fingerprint)
    ).first()
    if issued is not None and (issued.revoked_at is not None or issued.ca_revoked):
        raise ProofError("not-valid")
    taken = session.scalars(
        select(ClientCertificate).where(ClientCertificate.fingerprint == cert.fingerprint)
    ).first()
    if taken is not None:
        raise ProofError("taken")
    added = ClientCertificate(
        user_id=user.id,
        fingerprint=cert.fingerprint,
        subject=cert.subject,
        issuer=cert.issuer,
        not_after=cert.not_after,
    )
    try:
        with session.begin_nested():
            user.certificates.append(added)
            session.flush()
    except IntegrityError:
        # Registered meanwhile, by a second request at the same moment.
        raise ProofError("taken") from None
    audit.record(
        session,
        actor=actor,
        action="auth.certificate.add",
        target=accounts.target(user),
        details=personal.apart(
            session,
            "auth.certificate.add",
            {
                "subject": cert.subject,
                "issuer": cert.issuer,
                "sha256": cert.fingerprint.hex(),
                "proof": proof,
            },
            user_id=user.id,
        ),
    )
    return added


def register_signed(
    session: Session, user: User, *, code: str, data: bytes, signature: bytes, actor: str
) -> ClientCertificate:
    """Register a certificate uploaded with a signature of :func:`statement`; the caller commits.

    Args:
        session: The database session.
        user: The signed-in account, which asked for the code.
        code: The code.
        data: The certificate, PEM or DER.
        signature: The signature, as ``openssl`` writes it.
        actor: Who registers it, for the audit log.

    Returns:
        The registered certificate.

    Raises:
        ProofError: If anything is wrong; the caller rolls back, and the
            code stays good until it expires.
    """
    _take(session, code, user)
    try:
        cert = mtls.parse(data)
    except mtls.CertificateError:
        raise ProofError("unreadable") from None
    _verify(cert.certificate, signature, statement(code))
    return _register(session, user, cert, actor=actor, proof="signature")


def register_presented(
    session: Session, cert: mtls.ClientCert, *, code: str
) -> tuple[User, ClientCertificate]:
    """Register the certificate presented on the mTLS listener; the caller commits.

    Args:
        session: The database session.
        cert: The certificate the TLS handshake proved.
        code: The code its owner was given.

    Returns:
        The account and the registered certificate.

    Raises:
        ProofError: If anything is wrong; the caller rolls back, and the
            code stays good until it expires.
    """
    user = _take(session, code, None)
    added = _register(session, user, cert, actor=f"{user.username} (mTLS)", proof="mtls")
    return user, added
