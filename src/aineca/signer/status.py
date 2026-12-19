# SPDX-License-Identifier: GPL-3.0-or-later
"""Build CRLs and OCSP responses whose signatures come from a key store.

As in :mod:`aineca.signer.certificates`, each structure is laid out with a
throwaway key, signed by the key store, and verified before it is returned.
"""

from __future__ import annotations

import datetime
import functools
from collections.abc import Iterable

from asn1crypto import crl as asn1_crl
from asn1crypto import ocsp as asn1_ocsp
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.types import CertificatePublicKeyTypes
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from aineca.audit.chain import verify_signature
from aineca.cryptofloor import KeyAlgorithm
from aineca.keystore import KeyHandle, KeyStore
from aineca.revocation import HASHES, REASONS, Entry, issuer_hashes
from aineca.signer.certificates import (
    SCHEMES,
    CertificateError,
    authority_key_identifier,
    certificate_signed_by,
    check_issuer,
    der_element,
    held_key_of,
    held_public_key,
    throwaway_key,
)

# id-pkix-ocsp-basic (RFC 6960, 4.2.1), as a DER element.
_OCSP_BASIC = bytes.fromhex("06092b0601050507300101")
_MAX_COMMON_NAME = 64


def make_crl(
    store: KeyStore,
    key: KeyHandle,
    issuer: x509.Certificate,
    listed: Iterable[Entry],
    *,
    number: int,
    this_update: datetime.datetime,
    next_update: datetime.datetime,
) -> x509.CertificateRevocationList:
    """Make a CA's CRL.

    Args:
        store: The open key store holding the CA's key.
        key: The CA's key.
        issuer: The CA's certificate.
        listed: The revoked certificates.
        number: Its number, higher than the last one's.
        this_update: When it is made.
        next_update: When the next one is due at the latest.

    Returns:
        The verified CRL.

    Raises:
        CertificateError: If the key is not the CA's.
    """
    if issuer.public_key() != held_key_of(store, key):
        raise CertificateError("the issuer certificate does not match the issuer key")
    # The constructor below does not check the dates as the setters would.
    if next_update <= this_update:
        raise CertificateError("a CRL's next update comes after its own date")
    revoked = []
    for entry in listed:
        one = (
            x509.RevokedCertificateBuilder().serial_number(entry.serial).revocation_date(entry.date)
        )
        # No reason is better left out than called unspecified (RFC 5280, 5.3.1).
        if entry.reason != "unspecified":
            reason = x509.CRLReason(REASONS[entry.reason])
            one = one.add_extension(reason, critical=False)
        revoked.append(one.build())
    identifier = authority_key_identifier(issuer)
    # The whole list at once: adding entries one by one copies it each time.
    builder = x509.CertificateRevocationListBuilder(
        issuer_name=issuer.subject,
        last_update=this_update,
        next_update=next_update,
        extensions=[
            x509.Extension(identifier.oid, False, identifier),
            x509.Extension(x509.CRLNumber.oid, False, x509.CRLNumber(number)),
        ],
        revoked_certificates=revoked,
    )
    scheme = SCHEMES[key.algorithm]
    layout = builder.sign(
        throwaway_key(key.algorithm),
        scheme.digest,  # type: ignore[arg-type]
        rsa_padding=padding.PKCS1v15() if scheme.pkcs1 else None,
    )
    assembled = asn1_crl.CertificateList.load(layout.public_bytes(serialization.Encoding.DER))
    assembled["signature"] = store.sign(key, layout.tbs_certlist_bytes, scheme.mechanism)
    crl = x509.load_der_x509_crl(assembled.dump(force=False))
    if not crl.is_signature_valid(issuer.public_key()):  # type: ignore[arg-type]
        raise CertificateError("the CRL's signature does not verify")
    return crl


def certify_responder(
    store: KeyStore,
    issuer_key: KeyHandle,
    issuer: x509.Certificate,
    public_key: bytes,
    *,
    not_before: datetime.datetime,
    not_after: datetime.datetime,
) -> x509.Certificate:
    """Let a key sign OCSP responses for a CA (RFC 6960, 4.2.2.2).

    The certificate says that its own revocation is not to be checked, so it
    must be short-lived.

    Args:
        store: The open key store holding the CA's key.
        issuer_key: The CA's key.
        issuer: The CA's certificate.
        public_key: The OCSP key, as a DER SubjectPublicKeyInfo.
        not_before: From when.
        not_after: Until when, at most the CA's own end.

    Returns:
        The verified certificate.

    Raises:
        CertificateError: If the CA or the key is refused.
    """
    if issuer.public_key() != held_key_of(store, issuer_key):
        raise CertificateError("the issuer certificate does not match the issuer key")
    check_issuer(issuer, for_ca=False)
    public: CertificatePublicKeyTypes = held_public_key(public_key)
    if public == issuer.public_key():
        raise CertificateError("a CA's key does not sign its OCSP responses")
    names = issuer.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    common_name = f"OCSP {names[0].value!s}"[:_MAX_COMMON_NAME] if names else "OCSP"
    kept = {NameOID.COUNTRY_NAME, NameOID.ORGANIZATION_NAME}
    subject = x509.Name(
        [
            *(attribute for attribute in issuer.subject if attribute.oid in kept),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    usage = x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(min(not_after, issuer.not_valid_after_utc))
        .add_extension(usage, critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
        .add_extension(x509.OCSPNoCheck(), critical=False)
        .add_extension(authority_key_identifier(issuer), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
    )
    certificate = certificate_signed_by(store, issuer_key, builder)
    certificate.verify_directly_issued_by(issuer)
    return certificate


@functools.cache
def _throwaway_responder(algorithm: KeyAlgorithm) -> x509.Certificate:
    """A certificate for the throwaway key, which the layout wants to see.

    Args:
        algorithm: The algorithm.

    Returns:
        A self-signed certificate, never trusted.
    """
    key, name = throwaway_key(algorithm), x509.Name([])
    start = datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=1))
        .sign(key, SCHEMES[algorithm].digest)  # type: ignore[arg-type]
    )


def _key_hash(public_key: CertificatePublicKeyTypes) -> bytes:
    """The SHA-1 by which an OCSP response names the key that signed it.

    Args:
        public_key: The key.

    Returns:
        The hash (RFC 6960, 4.2.1, ``KeyHash``).
    """
    return x509.SubjectKeyIdentifier.from_public_key(public_key).digest


def sign_response(
    store: KeyStore,
    key: KeyHandle,
    responder: x509.Certificate,
    issuer: bytes,
    *,
    algorithm: str,
    serial: int,
    revoked: Entry | None,
    this_update: datetime.datetime,
    next_update: datetime.datetime,
) -> bytes:
    """Sign the OCSP response about a certificate.

    Args:
        store: The open key store holding the OCSP key.
        key: The OCSP key.
        responder: Its certificate, from the CA.
        issuer: The CA's certificate, in DER.
        algorithm: The hash that names the CA: a key of ``revocation.HASHES``.
        serial: The certificate's serial number.
        revoked: Its revocation, if it is revoked.
        this_update: When this is known to be true.
        next_update: Until when the response may be used.

    Returns:
        The verified response, in DER.

    Raises:
        CertificateError: If the key is not the responder's.
    """
    public = store.public_key(key)
    if responder.public_key() != held_public_key(public):
        raise CertificateError("the OCSP certificate does not match the OCSP key")
    name_hash, key_hash = issuer_hashes(issuer, algorithm)
    reason = revoked.reason if revoked else "unspecified"
    stand_in = _throwaway_responder(key.algorithm)
    layout = (
        ocsp.OCSPResponseBuilder()
        .add_response_by_hash(
            name_hash,
            key_hash,
            serial,
            HASHES[algorithm],
            ocsp.OCSPCertStatus.REVOKED if revoked else ocsp.OCSPCertStatus.GOOD,
            this_update,
            next_update,
            revoked.date if revoked else None,
            REASONS[reason] if reason != "unspecified" else None,
        )
        .responder_id(ocsp.OCSPResponderEncoding.HASH, stand_in)
        .sign(throwaway_key(key.algorithm), SCHEMES[key.algorithm].digest)
    )
    # Name the real key instead of the throwaway one: both hashes are as long.
    stand_in_hash = _key_hash(stand_in.public_key())
    if layout.tbs_response_bytes.count(stand_in_hash) != 1:
        raise CertificateError("unexpected OCSP response layout")
    to_sign = layout.tbs_response_bytes.replace(stand_in_hash, _key_hash(responder.public_key()))
    mechanism = SCHEMES[key.algorithm].mechanism
    signature = store.sign(key, to_sign, mechanism)
    if not verify_signature(public, mechanism.value, to_sign, signature):
        raise CertificateError("the OCSP response's signature does not verify")
    laid_out = asn1_ocsp.OCSPResponse.load(layout.public_bytes(serialization.Encoding.DER))
    scheme = laid_out["response_bytes"]["response"].parsed["signature_algorithm"].dump()
    certificate = responder.public_bytes(serialization.Encoding.DER)
    # OCSPResponse { successful, [0] { id-pkix-ocsp-basic, OCTET STRING {
    #   BasicOCSPResponse { tbs, algorithm, signature, [0] { certificates } } } } }
    basic = der_element(
        0x30,
        to_sign
        + scheme
        + der_element(0x03, b"\x00" + signature)
        + der_element(0xA0, der_element(0x30, certificate)),
    )
    body = der_element(0xA0, der_element(0x30, _OCSP_BASIC + der_element(0x04, basic)))
    der = der_element(0x30, der_element(0x0A, b"\x00") + body)
    result = ocsp.load_der_ocsp_response(der)
    if (result.tbs_response_bytes, result.signature) != (to_sign, signature):
        raise CertificateError("unexpected OCSP response layout")
    return der
