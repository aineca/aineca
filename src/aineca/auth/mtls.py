# SPDX-License-Identifier: GPL-3.0-or-later
"""Client certificates, for the API and the enrolment protocols (ADR 0027).

Only the mTLS listener (``aineca-mtls``) sees client certificates: its
gunicorn terminates TLS itself and requires a certificate signed by one of
the client CAs it trusts, so the certificate is read from the TLS connection,
never from a request header. AINECA then only accepts a certificate that an
account has registered, by SHA-256 fingerprint, and that is within its
validity period. Web pages never use client certificates.
"""

from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from flask import current_app, request

from aineca import proxies, readx509
from aineca.audit import chain


class CertificateError(ValueError):
    """Raised for a certificate that cannot be read."""


@dataclass(frozen=True)
class ClientCert:
    """A parsed client certificate."""

    fingerprint: bytes
    subject: str
    issuer: str
    not_before: datetime.datetime
    not_after: datetime.datetime
    certificate: x509.Certificate = field(compare=False, repr=False)

    def valid_now(self) -> bool:
        """Whether the current time is within the validity period."""
        now = chain.now()
        return self.not_before <= now <= self.not_after


def parse(data: bytes) -> ClientCert:
    """Read a certificate in PEM or DER.

    Args:
        data: The certificate.

    Returns:
        Its fingerprint, names and validity.

    Raises:
        CertificateError: If it is not a certificate.
    """
    try:
        certificate = readx509.certificate(data)
    except readx509.UnreadableError as exc:
        raise CertificateError("not an X.509 certificate") from exc
    if not (readx509.shows_as_is(certificate.subject) and readx509.shows_as_is(certificate.issuer)):
        raise CertificateError("its names hold control or invisible characters")
    der = certificate.public_bytes(Encoding.DER)
    return ClientCert(
        fingerprint=hashlib.sha256(der).digest(),
        subject=certificate.subject.rfc4514_string(),
        issuer=certificate.issuer.rfc4514_string(),
        not_before=certificate.not_valid_before_utc,
        not_after=certificate.not_valid_after_utc,
        certificate=certificate,
    )


def presented() -> ClientCert | None:
    """The client certificate of the current request.

    Returns:
        The certificate on the mTLS listener, or None on any other listener,
        or for a certificate out of its validity.
    """
    sock = proxies.tls_socket(request.environ)
    if sock is None:
        return None
    der = sock.getpeercert(binary_form=True)
    if not der:
        return None
    try:
        cert = parse(der)
    except CertificateError:
        current_app.logger.warning("unreadable client certificate on the mTLS listener")
        return None
    return cert if cert.valid_now() else None
