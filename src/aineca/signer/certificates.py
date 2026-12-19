# SPDX-License-Identifier: GPL-3.0-or-later
"""Build CA certificates and requests whose signatures come from a key store.

pyca/cryptography builds and signs X.509 structures only with a private key it
holds, and a key store never hands one out. So each structure is first signed
with a throwaway key of the same algorithm, which fixes every byte of the
to-be-signed part except the public key; the key store then signs those bytes,
and the signature replaces the throwaway one (asn1crypto keeps the rest
byte for byte). The result is parsed again and its signature verified before
it is returned, so a wrong assembly can never leave this module.

The two hierarchies of ADR 0002 never mix: a classical CA (EC, RSA) only
certifies classical keys, an ML-DSA CA only ML-DSA keys.
"""

from __future__ import annotations

import datetime
import functools
from collections.abc import Callable
from dataclasses import dataclass
from typing import cast

from asn1crypto import csr as asn1_csr
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa
from cryptography.hazmat.primitives.asymmetric.types import (
    CertificateIssuerPrivateKeyTypes,
    CertificatePublicKeyTypes,
)
from cryptography.x509.oid import AuthorityInformationAccessOID

from aineca import readx509
from aineca.cryptofloor import KeyAlgorithm, hierarchy, key_algorithm
from aineca.keystore import KeyHandle, KeyStore, SignatureMechanism
from aineca.profiles import KeyRefusedError, ProfileSpec, check_key, usage_extensions
from aineca.profiles.ca import MAX_YEARS, ROOT, SUBORDINATE, CASpec
from aineca.profiles.identity import Identity
from aineca.revocation import Addresses

_DER_LONG_FORM = 0x80  # lengths from 128 bytes take the long form


class CertificateError(ValueError):
    """A certificate or request cannot be built or accepted."""


@dataclass(frozen=True, slots=True)
class Scheme:
    """How a key of one algorithm signs.

    Attributes:
        mechanism: The key store's signature mechanism.
        digest: The hash the signature covers, if any.
        pkcs1: Whether it is an RSA PKCS#1 v1.5 signature.
    """

    mechanism: SignatureMechanism
    digest: hashes.HashAlgorithm | None
    pkcs1: bool = False


SCHEMES: dict[KeyAlgorithm, Scheme] = {
    KeyAlgorithm.EC_P384: Scheme(SignatureMechanism.ECDSA_SHA384, hashes.SHA384()),
    KeyAlgorithm.EC_P521: Scheme(SignatureMechanism.ECDSA_SHA512, hashes.SHA512()),
    KeyAlgorithm.RSA_3072: Scheme(SignatureMechanism.RSA_PKCS1_SHA384, hashes.SHA384(), True),
    KeyAlgorithm.RSA_4096: Scheme(SignatureMechanism.RSA_PKCS1_SHA384, hashes.SHA384(), True),
    KeyAlgorithm.ML_DSA_44: Scheme(SignatureMechanism.ML_DSA, None),
    KeyAlgorithm.ML_DSA_65: Scheme(SignatureMechanism.ML_DSA, None),
    KeyAlgorithm.ML_DSA_87: Scheme(SignatureMechanism.ML_DSA, None),
}


@functools.cache
def throwaway_key(algorithm: KeyAlgorithm) -> CertificateIssuerPrivateKeyTypes:
    """A key of the algorithm, used only to lay out a structure, never trusted.

    Args:
        algorithm: The algorithm.

    Returns:
        A private key held in memory for the process's lifetime.
    """
    match algorithm.family:
        case "ec":
            curve = ec.SECP384R1() if algorithm is KeyAlgorithm.EC_P384 else ec.SECP521R1()
            return ec.generate_private_key(curve)
        case "rsa":
            size = 3072 if algorithm is KeyAlgorithm.RSA_3072 else 4096
            return rsa.generate_private_key(public_exponent=65537, key_size=size)
    generate: dict[KeyAlgorithm, Callable[[], CertificateIssuerPrivateKeyTypes]] = {
        KeyAlgorithm.ML_DSA_44: mldsa.MLDSA44PrivateKey.generate,
        KeyAlgorithm.ML_DSA_65: mldsa.MLDSA65PrivateKey.generate,
        KeyAlgorithm.ML_DSA_87: mldsa.MLDSA87PrivateKey.generate,
    }
    return generate[algorithm]()


def _lay_out_certificate(
    builder: x509.CertificateBuilder, algorithm: KeyAlgorithm
) -> x509.Certificate:
    scheme = SCHEMES[algorithm]
    rsa_padding = padding.PKCS1v15() if scheme.pkcs1 else None
    return builder.sign(throwaway_key(algorithm), scheme.digest, rsa_padding=rsa_padding)  # type: ignore[arg-type]


def _lay_out_request(
    builder: x509.CertificateSigningRequestBuilder, algorithm: KeyAlgorithm
) -> x509.CertificateSigningRequest:
    scheme = SCHEMES[algorithm]
    rsa_padding = padding.PKCS1v15() if scheme.pkcs1 else None
    return builder.sign(throwaway_key(algorithm), scheme.digest, rsa_padding=rsa_padding)  # type: ignore[arg-type]


def der_element(tag: int, contents: bytes) -> bytes:
    """Encode one DER element.

    Args:
        tag: The tag byte.
        contents: The contents.

    Returns:
        Tag, length and contents.
    """
    size = len(contents)
    if size < _DER_LONG_FORM:
        return bytes([tag, size]) + contents
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + contents


def _der_contents(element: bytes) -> bytes:
    """Return the contents of one DER element, without its tag and length.

    Args:
        element: The element.

    Returns:
        Its contents.
    """
    first = element[1]
    if first < _DER_LONG_FORM:
        return element[2 : 2 + first]
    count = first & 0x7F
    size = int.from_bytes(element[2 : 2 + count], "big")
    return element[2 + count : 2 + count + size]


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC).replace(microsecond=0)


def _years(start: datetime.datetime, years: int) -> datetime.datetime:
    try:
        return start.replace(year=start.year + years)
    except ValueError:  # 29 February
        return start.replace(year=start.year + years, day=28)


def parse_subject(text: str) -> x509.Name:
    """Parse a distinguished name in RFC 4514 form (``CN=…,O=…,C=FR``).

    Args:
        text: The name.

    Returns:
        The name.

    Raises:
        CertificateError: If it does not parse or has no common name.
    """
    try:
        name = x509.Name.from_rfc4514_string(text)
    except ValueError as exc:
        raise CertificateError(f"not a distinguished name: {text!r}") from exc
    if not name.get_attributes_for_oid(x509.NameOID.COMMON_NAME):
        raise CertificateError("a CA name needs a common name (CN=…)")
    return _readable(name)


def _readable(name: x509.Name) -> x509.Name:
    """Refuse a name that would not show as it is: the last check before signing.

    Args:
        name: The subject to certify.

    Returns:
        The same name.

    Raises:
        CertificateError: If a value holds control or invisible characters.
    """
    if not readx509.shows_as_is(name):
        raise CertificateError("the name holds control or invisible characters")
    return name


def held_public_key(der: bytes | CertificatePublicKeyTypes) -> CertificatePublicKeyTypes:
    """Load a public key and check it is one AINECA may hold.

    Args:
        der: A DER SubjectPublicKeyInfo, or a key already loaded.

    Returns:
        The key.

    Raises:
        CertificateError: If it is below the floor or of a type AINECA does
            not hold.
    """
    public = serialization.load_der_public_key(der) if isinstance(der, bytes) else der
    try:
        key_algorithm(public)
    except ValueError as exc:
        raise CertificateError(f"the key is refused: {exc}") from None
    return cast("CertificatePublicKeyTypes", public)


def held_key_of(store: KeyStore, key: KeyHandle) -> CertificatePublicKeyTypes:
    """The public key of a key in a store, checked against the crypto floor.

    Args:
        store: The open store.
        key: The key.

    Returns:
        Its public key.
    """
    return held_public_key(store.public_key(key))


def certificate_signed_by(
    store: KeyStore, key: KeyHandle, builder: x509.CertificateBuilder
) -> x509.Certificate:
    """Sign a certificate with a key in a store.

    Args:
        store: The open store.
        key: The issuer's key.
        builder: The certificate, complete but for its signature.

    Returns:
        The signed certificate.
    """
    layout = _lay_out_certificate(builder, key.algorithm)
    signature = store.sign(key, layout.tbs_certificate_bytes, SCHEMES[key.algorithm].mechanism)
    assembled = asn1_x509.Certificate.load(layout.public_bytes(serialization.Encoding.DER))
    assembled["signature_value"] = signature
    return x509.load_der_x509_certificate(assembled.dump(force=False))


def _ca_key_usage() -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=False,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=True,
        crl_sign=True,
        encipher_only=False,
        decipher_only=False,
    )


def _check_profile(spec: CASpec | None, kind: str, algorithm: KeyAlgorithm, years: int) -> None:
    """Refuse a CA certificate that its profile, or AINECA itself, does not allow.

    Args:
        spec: The profile, if any.
        kind: ``root`` or ``subordinate``.
        algorithm: The type of the key to certify.
        years: Validity in years.

    Raises:
        CertificateError: If it is refused.
    """
    longest = MAX_YEARS[kind]
    if spec is not None:
        longest = min(longest, spec.max_years)
        if spec.kind != kind:
            raise CertificateError(f"the profile is for a {spec.kind} CA, not a {kind} CA")
        if algorithm.value not in spec.key_types:
            raise CertificateError(f"the profile does not allow {algorithm} keys")
    if not 1 <= years <= longest:
        article = "a root" if kind == ROOT else "a subordinate CA"
        under = " under this profile" if spec is not None else ""
        raise CertificateError(f"{article} is valid for 1 to {longest} years{under}")


def create_root(
    store: KeyStore, key: KeyHandle, subject: x509.Name, years: int, spec: CASpec | None = None
) -> x509.Certificate:
    """Self-sign a root CA certificate with a key from the store.

    Args:
        store: The open key store holding the root key.
        key: The root key.
        subject: The root's name, also its issuer.
        years: Validity in years, at most 30.
        spec: The profile to follow; without one, no path length is set.

    Returns:
        The verified root certificate.

    Raises:
        CertificateError: If the profile does not allow it, or the validity is
            out of range.
    """
    _check_profile(spec, ROOT, key.algorithm, years)
    path_length = spec.path_length if spec else None
    public = held_key_of(store, key)
    start = _now()
    builder = (
        x509.CertificateBuilder()
        .subject_name(_readable(subject))
        .issuer_name(subject)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(_years(start, years))
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        .add_extension(_ca_key_usage(), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
    )
    certificate = certificate_signed_by(store, key, builder)
    certificate.verify_directly_issued_by(certificate)
    return certificate


def create_request(
    store: KeyStore, key: KeyHandle, subject: x509.Name
) -> x509.CertificateSigningRequest:
    """Make a certificate request (PKCS#10) for a subordinate CA key.

    Args:
        store: The open key store holding the key.
        key: The subordinate CA's key.
        subject: The name requested.

    Returns:
        The request, its signature verified.
    """
    builder = x509.CertificateSigningRequestBuilder().subject_name(_readable(subject))
    layout = _lay_out_request(builder, key.algorithm)
    # Swap the throwaway public key for the real one in the request info, then
    # assemble CertificationRequest ::= SEQUENCE { info, algorithm, signature }.
    # (asn1crypto cannot re-encode ML-DSA keys, so this is done in DER.)
    throwaway_spki = (
        throwaway_key(key.algorithm)
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    contents = _der_contents(layout.tbs_certrequest_bytes)
    if contents.count(throwaway_spki) != 1:
        raise CertificateError("unexpected request layout")
    to_sign = der_element(0x30, contents.replace(throwaway_spki, store.public_key(key)))
    algorithm = asn1_csr.CertificationRequest.load(layout.public_bytes(serialization.Encoding.DER))[
        "signature_algorithm"
    ].dump()
    signature = store.sign(key, to_sign, SCHEMES[key.algorithm].mechanism)
    der = der_element(0x30, to_sign + algorithm + der_element(0x03, b"\x00" + signature))
    result = x509.load_der_x509_csr(der)
    if result.tbs_certrequest_bytes != to_sign or not result.is_signature_valid:
        raise CertificateError("the request's signature does not verify")
    return result


def check_issuer(issuer: x509.Certificate, *, for_ca: bool) -> None:
    """Refuse an issuer that may not certify now.

    Args:
        issuer: The issuer's certificate.
        for_ca: Whether it is to certify a subordinate CA.

    Raises:
        CertificateError: If it is not a CA, may not sign certificates, has a
            path length of 0 but is to certify a CA, or is outside its
            validity.
    """
    try:
        constraints = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = issuer.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        raise CertificateError("the issuer certificate is not a CA certificate") from None
    if not constraints.ca or not usage.key_cert_sign:
        raise CertificateError("the issuer certificate is not a CA certificate")
    if for_ca and constraints.path_length == 0:
        raise CertificateError("the issuer may not certify subordinate CAs (path length 0)")
    now = _now()
    if not issuer.not_valid_before_utc <= now <= issuer.not_valid_after_utc:
        raise CertificateError("the issuer certificate is not valid now")


def authority_key_identifier(issuer: x509.Certificate) -> x509.AuthorityKeyIdentifier:
    """The authority key identifier of what an issuer signs.

    Args:
        issuer: The issuer's certificate.

    Returns:
        The extension's value.

    Raises:
        CertificateError: If the issuer's certificate has no subject key identifier.
    """
    try:
        found = issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    except x509.ExtensionNotFound:
        raise CertificateError("the issuer certificate has no subject key identifier") from None
    return x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(found)


def _path_length(spec: CASpec | None, issuer: x509.Certificate) -> int | None:
    """The path length of a subordinate CA: the profile's, or 0.

    Args:
        spec: The profile, if any.
        issuer: The issuer's certificate.

    Returns:
        The path length, None for no limit.

    Raises:
        CertificateError: If it promises more than the issuer may give.
    """
    wanted = spec.path_length if spec else 0
    allowed = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length
    if allowed is not None and (wanted is None or wanted >= allowed):
        raise CertificateError(
            f"the issuer's path length is {allowed}: the subordinate CA's must be lower"
        )
    return wanted


def _address_extensions(addresses: Addresses) -> list[x509.ExtensionType]:
    """The extensions saying where the issuer publishes its CRL and certificate.

    Args:
        addresses: The addresses; those left empty are not mentioned.

    Returns:
        The extensions, neither of them critical.
    """
    found: list[x509.ExtensionType] = []
    if addresses.crl:
        place = [x509.UniformResourceIdentifier(addresses.crl)]
        found.append(x509.CRLDistributionPoints([x509.DistributionPoint(place, None, None, None)]))
    access = [
        x509.AccessDescription(method, x509.UniformResourceIdentifier(url))
        for method, url in (
            (AuthorityInformationAccessOID.OCSP, addresses.ocsp),
            (AuthorityInformationAccessOID.CA_ISSUERS, addresses.issuer),
        )
        if url
    ]
    if access:
        found.append(x509.AuthorityInformationAccess(access))
    return found


def sign_subordinate(  # noqa: PLR0917
    store: KeyStore,
    issuer_key: KeyHandle,
    issuer: x509.Certificate,
    request: x509.CertificateSigningRequest,
    years: int,
    spec: CASpec | None = None,
) -> x509.Certificate:
    """Certify a subordinate CA from its request, with the issuer's key.

    The issuer must be a CA allowed to certify subordinate CAs, valid now; the
    request must carry a valid signature, a key AINECA may hold, and a key of
    the issuer's hierarchy; the certificate may not outlive the issuer.

    Args:
        store: The open key store holding the issuer's key.
        issuer_key: The issuer's key.
        issuer: The issuer's certificate.
        request: The subordinate's request.
        years: Validity in years, at most 15.
        spec: The profile to follow; without one, the path length is 0.

    Returns:
        The verified subordinate CA certificate.

    Raises:
        CertificateError: If any of the checks above fails.
    """
    issuer_public = held_key_of(store, issuer_key)
    if issuer.public_key() != issuer_public:
        raise CertificateError("the issuer certificate does not match the issuer key")
    check_issuer(issuer, for_ca=True)
    if not readx509.is_signed(request):
        raise CertificateError("the request's signature does not verify")
    try:
        public = held_public_key(request.public_key())
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise CertificateError(f"the request's key is refused: {exc}") from None
    algorithm = key_algorithm(public)
    _check_profile(spec, SUBORDINATE, algorithm, years)
    path_length = _path_length(spec, issuer)
    if hierarchy(algorithm) != hierarchy(issuer_key.algorithm):
        raise CertificateError(
            f"a {hierarchy(issuer_key.algorithm)} CA cannot certify a {algorithm} key"
        )
    start = _now()
    end = _years(start, years)
    if end > issuer.not_valid_after_utc:
        raise CertificateError(
            "the subordinate CA would outlive its issuer, which expires on "
            f"{issuer.not_valid_after_utc:%Y-%m-%d}: ask for fewer years (--years)"
        )
    builder = (
        x509.CertificateBuilder()
        .subject_name(_readable(request.subject))
        .issuer_name(issuer.subject)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        .add_extension(_ca_key_usage(), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        .add_extension(authority_key_identifier(issuer), critical=False)
    )
    addresses = Addresses(crl=spec.crl_url, issuer=spec.issuer_url) if spec else Addresses("", "")
    for extension in _address_extensions(addresses):
        builder = builder.add_extension(extension, critical=False)
    certificate = certificate_signed_by(store, issuer_key, builder)
    certificate.verify_directly_issued_by(issuer)
    return certificate


def issue(
    store: KeyStore,
    issuer_key: KeyHandle,
    issuer: x509.Certificate,
    spec: ProfileSpec,
    public_key: CertificatePublicKeyTypes,
    *,
    identity: Identity,
    days: int,
    addresses: Addresses | None = None,
) -> x509.Certificate:
    """Issue an end-entity certificate under a profile.

    Args:
        store: The open key store holding the issuer's key.
        issuer_key: The issuer's key.
        issuer: The issuer's certificate.
        spec: The profile.
        public_key: The key to certify.
        identity: Who the certificate names, checked against the profile.
        days: Validity in days.
        addresses: Where the issuer says what it revoked.

    Returns:
        The verified certificate.

    Raises:
        CertificateError: If the issuer, the key or the validity is refused.
    """
    if not 1 <= days <= spec.max_days:
        raise CertificateError(f"the profile allows 1 to {spec.max_days} days")
    if issuer.public_key() != held_key_of(store, issuer_key):
        raise CertificateError("the issuer certificate does not match the issuer key")
    check_issuer(issuer, for_ca=False)
    try:
        key_type = check_key(spec, public_key)
        usages = usage_extensions(spec, public_key)
    except KeyRefusedError as exc:
        raise CertificateError(str(exc)) from None
    if hierarchy(key_type) != hierarchy(issuer_key.algorithm):
        raise CertificateError(
            f"a {hierarchy(issuer_key.algorithm)} CA cannot certify a {key_type} key"
        )
    start = _now()
    end = start + datetime.timedelta(days=days)
    if end > issuer.not_valid_after_utc:
        raise CertificateError("the certificate would outlive its issuer")
    subject = identity.name()
    builder = (
        x509.CertificateBuilder()
        .subject_name(_readable(subject))
        .issuer_name(issuer.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(authority_key_identifier(issuer), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
    )
    for extension, critical in usages:
        builder = builder.add_extension(extension, critical)
    names = identity.alternative_names()
    if names is not None:
        # Critical when it is the only name (RFC 5280, 4.2.1.6).
        builder = builder.add_extension(names, critical=not subject.rdns)
    for extension in _address_extensions(addresses) if addresses else ():
        builder = builder.add_extension(extension, critical=False)
    certificate = certificate_signed_by(store, issuer_key, builder)
    certificate.verify_directly_issued_by(issuer)
    return certificate
