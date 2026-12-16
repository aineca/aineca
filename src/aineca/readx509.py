# SPDX-License-Identifier: GPL-3.0-or-later
"""Reading certificates, requests and CRLs that come from outside.

pyca/cryptography checks the outside of a structure when it loads it, and
reads the names, dates and entries only when they are used. A file made to
harm can thus load, then fail much later, where nobody expects it. Here
everything that AINECA uses is read at once: a file that cannot be read in
full is refused at the door.
"""

from __future__ import annotations

from collections.abc import Callable

from cryptography import x509

from aineca.inputs import is_line


class UnreadableError(ValueError):
    """Raised for a file that cannot be read, in full."""


def _read[T](load: Callable[[bytes], T], use: Callable[[T], object], data: bytes) -> T:
    try:
        found = load(data)
        use(found)
    except Exception:  # noqa: BLE001 (made by others: whatever goes wrong, it is refused)
        raise UnreadableError("it cannot be read") from None
    return found


def _not_negative(serial: int) -> int:
    # RFC 5280 wants a positive number, and the library fails later on others.
    if serial < 0:
        raise ValueError("negative serial number")
    return serial


def _use_certificate(found: x509.Certificate) -> object:
    return (
        found.subject.rfc4514_string(),
        found.issuer.rfc4514_string(),
        _not_negative(found.serial_number),
        found.not_valid_before_utc,
        found.not_valid_after_utc,
    )


def _use_certificates(found: list[x509.Certificate]) -> object:
    return [_use_certificate(one) for one in found]


def _use_crl(found: x509.CertificateRevocationList) -> object:
    return (
        found.issuer.rfc4514_string(),
        found.last_update_utc,
        found.next_update_utc,
        [
            (_not_negative(one.serial_number), one.revocation_date_utc, list(one.extensions))
            for one in found
        ],
    )


def shows_as_is(name: x509.Name) -> bool:
    """Whether a name holds no control nor invisible character.

    Args:
        name: The name.

    Returns:
        False for a name that would mislead whoever reads it.
    """
    return all(is_line(a.value) for a in name if isinstance(a.value, str))


def is_pem(data: bytes) -> bool:
    """Whether a file is in PEM, rather than DER.

    Args:
        data: The file.

    Returns:
        True for PEM.
    """
    return b"-----BEGIN" in data


def certificates(data: bytes) -> list[x509.Certificate]:
    """Read one or more certificates.

    Their extensions and their key are not read: what to do without them is for
    the caller to say.

    Args:
        data: The file, in PEM or DER.

    Returns:
        The certificates, at least one.

    Raises:
        UnreadableError: If it is something else.
    """
    if is_pem(data):
        return _read(x509.load_pem_x509_certificates, _use_certificates, data)
    return [_read(x509.load_der_x509_certificate, _use_certificate, data)]


def certificate(data: bytes) -> x509.Certificate:
    """Read a certificate, the first one if there are several.

    Args:
        data: The file, in PEM or DER.

    Returns:
        The certificate.

    Raises:
        UnreadableError: If it is something else.
    """
    return certificates(data)[0]


def request(data: bytes) -> x509.CertificateSigningRequest:
    """Read a certificate request (PKCS#10).

    Its signature is not verified, and its extensions and its key are not read.

    Args:
        data: The file, in PEM or DER.

    Returns:
        The request.

    Raises:
        UnreadableError: If it is something else.
    """
    load = x509.load_pem_x509_csr if is_pem(data) else x509.load_der_x509_csr
    return _read(load, lambda found: found.subject.rfc4514_string(), data)


def crl(data: bytes) -> x509.CertificateRevocationList:
    """Read a CRL and all its entries.

    Its signature is not verified, and its own extensions are not read.

    Args:
        data: The file, in PEM or DER.

    Returns:
        The CRL.

    Raises:
        UnreadableError: If it is something else.
    """
    load = x509.load_pem_x509_crl if is_pem(data) else x509.load_der_x509_crl
    return _read(load, _use_crl, data)


def is_signed(found: x509.CertificateSigningRequest) -> bool:
    """Whether a request is signed by its own key.

    Args:
        found: The request.

    Returns:
        False also for a key that cannot be read or used.
    """
    try:
        return found.is_signature_valid
    except Exception:  # noqa: BLE001 (made by others: whatever goes wrong, it is not signed)
        return False


def is_issued_by(found: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Whether a certificate names this issuer and is signed by its key.

    Args:
        found: The certificate.
        issuer: The certificate of the CA.

    Returns:
        False also for a key or an algorithm that cannot be used.
    """
    try:
        found.verify_directly_issued_by(issuer)
    except Exception:  # noqa: BLE001 (made by others: whatever goes wrong, it is not signed)
        return False
    return True
