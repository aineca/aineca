# SPDX-License-Identifier: GPL-3.0-or-later
"""CA certificates and requests signed through a key store (ADR 0002 hierarchies)."""

from __future__ import annotations

import datetime
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.x509 import verification

from aineca import profiles
from aineca.keystore import KeyAlgorithm, KeyHandle
from aineca.keystore.software import Argon2Parameters, SoftwareKeyStore
from aineca.profiles import templates
from aineca.profiles.identity import Identity
from aineca.signer import certificates as certs

FAST = Argon2Parameters(iterations=3, memory_kib=65536, lanes=1)
SECRET = b"correct horse battery staple"


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SoftwareKeyStore]:
    directory: Path = tmp_path_factory.mktemp("certs") / "store"
    SoftwareKeyStore.create("ceremony", directory, SECRET, kdf=FAST)
    opened = SoftwareKeyStore("ceremony", directory)
    with opened.session(SECRET):
        yield opened


def _name(text: str) -> x509.Name:
    return certs.parse_subject(f"CN={text},O=AINECA Tests,C=FR")


def _hierarchy(
    store: SoftwareKeyStore, algorithm: KeyAlgorithm
) -> tuple[KeyHandle, x509.Certificate, x509.Certificate]:
    root_key = store.generate_key(f"root {algorithm}", algorithm)
    sub_key = store.generate_key(f"sub {algorithm}", algorithm)
    root = certs.create_root(store, root_key, _name(f"Root {algorithm}"), 20)
    request = certs.create_request(store, sub_key, _name(f"Issuing {algorithm}"))
    sub = certs.sign_subordinate(store, root_key, root, request, 10)
    return root_key, root, sub


def _validate(root: x509.Certificate, sub: x509.Certificate) -> int:
    """Run RFC 5280 path validation with pyca's verifier and Web PKI CA rules."""
    verifier = (
        verification.PolicyBuilder()
        .store(verification.Store([root]))
        .time(datetime.datetime.now(datetime.UTC))
        .extension_policies(
            ca_policy=verification.ExtensionPolicy.webpki_defaults_ca(),
            ee_policy=verification.ExtensionPolicy.permit_all(),
        )
        .build_client_verifier()
    )
    return len(verifier.verify(sub, []).chain)


@pytest.mark.parametrize("algorithm", list(KeyAlgorithm), ids=str)
def test_hierarchy_for_every_held_algorithm(
    store: SoftwareKeyStore, algorithm: KeyAlgorithm
) -> None:
    root_key, root, sub = _hierarchy(store, algorithm)
    assert _validate(root, sub) == 2
    assert root.public_key() == serialization.load_der_public_key(store.public_key(root_key))
    constraints = root.extensions.get_extension_for_class(x509.BasicConstraints)
    assert constraints.critical
    assert constraints.value.ca
    assert constraints.value.path_length is None
    sub_constraints = sub.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert sub_constraints.ca
    assert sub_constraints.path_length == 0
    usage = sub.extensions.get_extension_for_class(x509.KeyUsage).value
    assert usage.key_cert_sign
    assert usage.crl_sign
    assert not usage.digital_signature
    aki = sub.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    ski = root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    assert aki.key_identifier == ski.digest
    assert sub.not_valid_after_utc <= root.not_valid_after_utc


def test_p384_and_ml_dsa_87_hierarchies_never_mix(store: SoftwareKeyStore) -> None:
    p384_key, p384_root, _ = _hierarchy(store, KeyAlgorithm.EC_P384)
    mldsa_key, mldsa_root, _ = _hierarchy(store, KeyAlgorithm.ML_DSA_87)
    assert mldsa_root.signature_algorithm_oid.dotted_string == "2.16.840.1.101.3.4.3.19"
    mldsa_sub = store.generate_key("sub ml-dsa-87 b", KeyAlgorithm.ML_DSA_87)
    p384_sub = store.generate_key("sub p384 b", KeyAlgorithm.EC_P384)
    mldsa_request = certs.create_request(store, mldsa_sub, _name("Mixed"))
    p384_request = certs.create_request(store, p384_sub, _name("Mixed"))
    with pytest.raises(certs.CertificateError, match="classical CA cannot certify a ml-dsa-87"):
        certs.sign_subordinate(store, p384_key, p384_root, mldsa_request, 5)
    with pytest.raises(certs.CertificateError, match="ml-dsa CA cannot certify a ec-p384"):
        certs.sign_subordinate(store, mldsa_key, mldsa_root, p384_request, 5)


def test_request_carries_the_store_key(store: SoftwareKeyStore) -> None:
    key = store.generate_key("request", KeyAlgorithm.ML_DSA_87)
    request = certs.create_request(store, key, _name("Request"))
    assert request.is_signature_valid
    spki = request.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert spki == store.public_key(key)
    assert request.subject == _name("Request")


@pytest.fixture(scope="module")
def p384(store: SoftwareKeyStore) -> tuple[KeyHandle, x509.Certificate, x509.Certificate]:
    return _hierarchy(store, KeyAlgorithm.EC_P384)


def _request_for(private: ec.EllipticCurvePrivateKey) -> x509.CertificateSigningRequest:
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(_name("Outside"))
        .sign(private, hashes.SHA384())
    )


def test_request_below_the_floor_is_refused(
    store: SoftwareKeyStore, p384: tuple[KeyHandle, x509.Certificate, x509.Certificate]
) -> None:
    key, root, _ = p384
    weak = _request_for(ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(certs.CertificateError, match="refused"):
        certs.sign_subordinate(store, key, root, weak, 5)


def test_request_with_a_bad_signature_is_refused(
    store: SoftwareKeyStore, p384: tuple[KeyHandle, x509.Certificate, x509.Certificate]
) -> None:
    key, root, _ = p384
    der = bytearray(
        _request_for(ec.generate_private_key(ec.SECP384R1())).public_bytes(
            serialization.Encoding.DER
        )
    )
    der[-5] ^= 0x01
    with pytest.raises(certs.CertificateError, match="does not verify"):
        certs.sign_subordinate(store, key, root, x509.load_der_x509_csr(bytes(der)), 5)


def test_issuer_must_match_and_be_a_ca(
    store: SoftwareKeyStore, p384: tuple[KeyHandle, x509.Certificate, x509.Certificate]
) -> None:
    key, root, sub = p384
    request = _request_for(ec.generate_private_key(ec.SECP384R1()))
    with pytest.raises(certs.CertificateError, match="does not match the issuer key"):
        certs.sign_subordinate(store, key, sub, request, 5)
    other_key = store.generate_key("other", KeyAlgorithm.EC_P384)
    with pytest.raises(certs.CertificateError, match="does not match the issuer key"):
        certs.sign_subordinate(store, other_key, root, request, 5)


def test_issuer_with_path_length_zero_is_refused(store: SoftwareKeyStore) -> None:
    root_key = store.generate_key("root pl0", KeyAlgorithm.EC_P384)
    sub_key = store.generate_key("sub pl0", KeyAlgorithm.EC_P384)
    root = certs.create_root(store, root_key, _name("Root pl0"), 20)
    sub = certs.sign_subordinate(
        store, root_key, root, certs.create_request(store, sub_key, _name("Sub pl0")), 10
    )
    request = _request_for(ec.generate_private_key(ec.SECP384R1()))
    with pytest.raises(certs.CertificateError, match="path length 0"):
        certs.sign_subordinate(store, sub_key, sub, request, 5)


def test_validity_limits(
    store: SoftwareKeyStore, p384: tuple[KeyHandle, x509.Certificate, x509.Certificate]
) -> None:
    key, root, _ = p384
    for years in (0, certs.MAX_YEARS["root"] + 1):
        with pytest.raises(certs.CertificateError, match="root is valid"):
            certs.create_root(store, key, _name("Root"), years)
    request = _request_for(ec.generate_private_key(ec.SECP384R1()))
    with pytest.raises(certs.CertificateError, match="subordinate CA is valid"):
        certs.sign_subordinate(store, key, root, request, certs.MAX_YEARS["subordinate"] + 1)
    short_root = certs.create_root(store, key, _name("Short root"), 2)
    with pytest.raises(certs.CertificateError, match="outlive its issuer"):
        certs.sign_subordinate(store, key, short_root, request, 3)


def test_an_end_entity_certificate_stays_within_its_issuer(
    store: SoftwareKeyStore, p384: tuple[KeyHandle, x509.Certificate, x509.Certificate]
) -> None:
    key, _root, _ = p384
    spec = profiles.parse({**templates.content("tls-server", profiles.HIERARCHIES), "title": "t"})
    identity = Identity({"CN": "www.example.org"}, {"dns": ("www.example.org",)})
    public = ec.generate_private_key(ec.SECP384R1()).public_key()
    one_year = certs.create_root(store, key, _name("One year root"), 1)
    assert spec.max_days > 366
    with pytest.raises(certs.CertificateError, match="outlive its issuer"):
        certs.issue(store, key, one_year, spec, public, identity=identity, days=spec.max_days)
    # Nor does a classical CA certify a post-quantum key.
    quantum = mldsa.MLDSA65PrivateKey.generate().public_key()
    with pytest.raises(certs.CertificateError, match="cannot certify"):
        certs.issue(store, key, one_year, spec, quantum, identity=identity, days=30)


@pytest.mark.parametrize("text", ["", "not a name", "O=No Common Name,C=FR"])
def test_subject_needs_a_common_name(text: str) -> None:
    with pytest.raises(certs.CertificateError):
        certs.parse_subject(text)
