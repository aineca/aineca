# SPDX-License-Identifier: GPL-3.0-or-later
"""Client certificates passed on by the reverse proxy (optional mTLS).

The proxy terminates TLS, checks the client certificate against the client
CA it trusts, and passes the certificate in a request header named by the
``AUTH_CLIENT_CERT_HEADER`` setting; it must remove any such header sent by
the client. AINECA then only accepts a certificate that an account has
registered, by SHA-256 fingerprint, and that is within its validity period.

Accepted header formats: RFC 9440 (``:base64 DER:``), Nginx's
``$ssl_client_escaped_cert`` (URL-encoded PEM) and plain base64 DER
(HAProxy ``%[ssl_c_der,base64]``).
"""

from __future__ import annotations

import base64
import binascii
import datetime
import hashlib
import re
import urllib.parse
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from flask import current_app, request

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
        if b"-----BEGIN" in data:
            certificate = x509.load_pem_x509_certificate(data)
        else:
            certificate = x509.load_der_x509_certificate(data)
    except ValueError as exc:
        raise CertificateError("not an X.509 certificate") from exc
    der = certificate.public_bytes(Encoding.DER)
    return ClientCert(
        fingerprint=hashlib.sha256(der).digest(),
        subject=certificate.subject.rfc4514_string(),
        issuer=certificate.issuer.rfc4514_string(),
        not_before=certificate.not_valid_before_utc,
        not_after=certificate.not_valid_after_utc,
    )


_PEM = re.compile(r"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----")


def from_header(value: str) -> ClientCert:
    """Read the certificate from the proxy's header.

    Args:
        value: The header value.

    Returns:
        The certificate.

    Raises:
        CertificateError: If it cannot be read.
    """
    value = value.strip()
    try:
        if value.startswith(":") and value.endswith(":"):
            return parse(base64.b64decode(value[1:-1], validate=True))
        unquoted = urllib.parse.unquote(value)
        pem = _PEM.search(unquoted)
        if pem:
            # Newlines may have become spaces on the way (Apache mod_headers).
            return parse(base64.b64decode("".join(pem.group(1).split()), validate=True))
        return parse(base64.b64decode(value, validate=True))
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise CertificateError("not an X.509 certificate") from exc


def presented() -> ClientCert | None:
    """The client certificate of the current request, if mTLS is set up.

    Returns:
        The certificate, or None without the setting, the header, or with a
        header that cannot be read or a certificate out of its validity.
    """
    header = current_app.config["AUTH_CLIENT_CERT_HEADER"]
    if not header:
        return None
    value = request.headers.get(header, "")
    if not value:
        return None
    try:
        cert = from_header(value)
    except CertificateError:
        current_app.logger.warning("unreadable client certificate in %s", header)
        return None
    return cert if cert.valid_now() else None
