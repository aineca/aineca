# SPDX-License-Identifier: GPL-3.0-or-later
"""zlint and pkilint on the certificates AINECA makes (ADR 0013).

Every certificate here is signed through a key store by the signer's own
code: both CAs of a hierarchy, and one certificate per profile template.
``TEST_ZLINT`` names the zlint program.
"""

from __future__ import annotations

import datetime
import json
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.hazmat.primitives.serialization import Encoding

from aineca import profiles
from aineca.keystore import KeyAlgorithm, KeyHandle
from aineca.keystore.software import Argon2Parameters, SoftwareKeyStore
from aineca.profiles import templates
from aineca.signer import certificates as certs

FAST = Argon2Parameters(iterations=3, memory_kib=65536, lanes=1)
SECRET = b"correct horse battery staple"
# What applies to a private PKI: the RFCs, not the browsers' rules for public CAs.
ZLINT_SOURCES = "RFC3279,RFC5280,RFC5480,RFC5891,RFC8813,RFC9881,Community"
CA_KEYS = {"classical": KeyAlgorithm.EC_P384, "ml-dsa": KeyAlgorithm.ML_DSA_87}


@pytest.fixture(scope="module")
def zlint() -> str:
    path = os.environ.get("TEST_ZLINT", "")
    if not path:
        if os.environ.get("TEST_REQUIRE_SERVICES") == "1":
            pytest.fail("TEST_ZLINT is not set")
        pytest.skip("TEST_ZLINT is not set")
    return path


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SoftwareKeyStore]:
    directory = tmp_path_factory.mktemp("lint") / "store"
    SoftwareKeyStore.create("lint", directory, SECRET, kdf=FAST)
    opened = SoftwareKeyStore("lint", directory)
    with opened.session(SECRET):
        yield opened


Hierarchy = tuple[x509.Certificate, KeyHandle, x509.Certificate]


def _hierarchy(store: SoftwareKeyStore, algorithm: KeyAlgorithm) -> Hierarchy:
    def name(kind: str) -> x509.Name:
        return certs.parse_subject(f"CN={kind} {algorithm},O=AINECA Tests,C=FR")

    root_key = store.generate_key(f"root {algorithm}", algorithm)
    key = store.generate_key(f"issuing {algorithm}", algorithm)
    root = certs.create_root(store, root_key, name("Root"), 20)
    request = certs.create_request(store, key, name("Issuing"))
    return root, key, certs.sign_subordinate(store, root_key, root, request, 10)


@pytest.fixture(scope="module")
def hierarchies(store: SoftwareKeyStore) -> dict[str, Hierarchy]:
    return {name: _hierarchy(store, algorithm) for name, algorithm in CA_KEYS.items()}


def _lint(zlint: str, certificate: x509.Certificate, path: Path) -> list[str]:
    """Both linters' findings, from warning up."""
    path.write_bytes(certificate.public_bytes(Encoding.PEM))
    out = subprocess.run(
        [zlint, "-includeSources", ZLINT_SOURCES, str(path)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    results = json.loads(out)
    assert len(results) > 50, "zlint ran too few lints"
    found = [
        f"zlint {name}: {result}"
        for name, result in results.items()
        if result["result"] in {"warn", "error", "fatal"}
    ]
    program = Path(sys.executable).parent / "lint_pkix_cert"
    pkilint = subprocess.run(
        [program, "lint", "-s", "WARNING", "-f", "JSON", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    report = json.loads(pkilint.stdout)
    for result in report["results"]:
        found += [
            f"pkilint {f['code']} at {result['node_path']}" for f in result["finding_descriptions"]
        ]
    return found


@pytest.mark.parametrize("algorithm", list(KeyAlgorithm), ids=str)
def test_ca_certificates_lint_clean(
    store: SoftwareKeyStore, zlint: str, tmp_path: Path, algorithm: KeyAlgorithm
) -> None:
    root, _key, subordinate = _hierarchy(store, algorithm)
    assert _lint(zlint, root, tmp_path / "root.pem") == []
    assert _lint(zlint, subordinate, tmp_path / "subordinate.pem") == []


SAMPLE_NAMES: dict[str, x509.GeneralName] = {
    "dns": x509.DNSName("www.example.org"),
    "email": x509.RFC822Name("max@example.org"),
}
SUBJECT = {"CN": "www.example.org", "O": "AINECA Tests"}
KEYS = {
    "ec": lambda: ec.generate_private_key(ec.SECP384R1()),
    "rsa": lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072),
    "ml-dsa": mldsa.MLDSA65PrivateKey.generate,
}


def _end_entity(
    store: SoftwareKeyStore, hierarchy: Hierarchy, spec: profiles.ProfileSpec, public_key: object
) -> x509.Certificate:
    _root, issuer_key, issuer = hierarchy
    start = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    subject = ",".join(f"{a}={SUBJECT[a]}" for a, w in spec.subject.items())
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name.from_rfc4514_string(subject))
        .issuer_name(issuer.subject)
        .public_key(public_key)  # type: ignore[arg-type]
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=spec.default_days))
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
                issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key),  # type: ignore[arg-type]
            critical=False,
        )
    )
    for extension, critical in profiles.usage_extensions(spec, public_key):  # type: ignore[arg-type]
        builder = builder.add_extension(extension, critical)
    names = [SAMPLE_NAMES[k] for k, rule in spec.san.items() if rule == "required"]
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    certificate = certs._certificate_signed_by(store, issuer_key, builder)
    certificate.verify_directly_issued_by(issuer)
    return certificate


@pytest.mark.parametrize("kind", KEYS)
@pytest.mark.parametrize("template", templates.TEMPLATES)
def test_every_template_lints_clean(  # noqa: PLR0917
    store: SoftwareKeyStore,
    hierarchies: dict[str, Hierarchy],
    zlint: str,
    tmp_path: Path,
    template: str,
    kind: str,
) -> None:
    content = {**templates.content(template, profiles.HIERARCHIES), "title": template}
    spec = profiles.parse(content)
    hierarchy = hierarchies["ml-dsa" if kind == "ml-dsa" else "classical"]
    certificate = _end_entity(store, hierarchy, spec, KEYS[kind]().public_key())
    assert _lint(zlint, certificate, tmp_path / "certificate.pem") == []


def test_the_linters_do_complain(zlint: str, tmp_path: Path) -> None:
    """A wrong certificate is reported by both, so clean results mean something."""
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name.from_rfc4514_string("CN=Bad")
    start = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=False)
        .sign(key, hashes.SHA384())
    )
    found = _lint(zlint, certificate, tmp_path / "bad.pem")
    assert any(f.startswith("zlint") for f in found)
    assert any(f.startswith("pkilint") for f in found)
