# SPDX-License-Identifier: GPL-3.0-or-later
"""zlint and pkilint on the certificates AINECA makes (ADR 0013).

Every certificate here is signed through a key store by the signer's own
code: both CAs of a hierarchy, one certificate per profile template, and that
of an OCSP key. pkilint also reads the CRLs and the OCSP responses.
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
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.hazmat.primitives.serialization import Encoding

from aineca import profiles
from aineca.keystore import KeyAlgorithm, KeyHandle
from aineca.keystore.software import Argon2Parameters, SoftwareKeyStore
from aineca.profiles import ca, templates
from aineca.profiles.identity import Identity
from aineca.revocation import HASHES, Addresses, Entry
from aineca.signer import certificates as certs
from aineca.signer import status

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


@pytest.mark.parametrize("algorithm", CA_KEYS.values(), ids=str)
def test_profiled_ca_certificates_lint_clean(
    store: SoftwareKeyStore, zlint: str, tmp_path: Path, algorithm: KeyAlgorithm
) -> None:
    """With a path length on the root, and addresses in the subordinate CA."""

    def spec(kind: str, **changes: Any) -> ca.CASpec:
        content = {**ca.template(kind), "title": kind, "key_types": [algorithm.value]}
        return ca.parse({**content, **changes})

    root_key, key = (store.generate_key(f"{n} {algorithm}", algorithm) for n in ("pr", "pi"))
    name = certs.parse_subject("CN=Profiled Root,O=AINECA Tests,C=FR")
    root = certs.create_root(store, root_key, name, 20, spec("root", path_length=2))
    request = certs.create_request(store, key, certs.parse_subject("CN=Profiled CA,C=FR"))
    addresses = {
        "crl_url": "http://pki.example.org/root.crl",
        "issuer_url": "http://pki.example.org/root.crt",
    }
    under = spec("subordinate", path_length=1, **addresses)
    subordinate = certs.sign_subordinate(store, root_key, root, request, 10, under)
    assert _lint(zlint, root, tmp_path / "root.pem") == []
    assert _lint(zlint, subordinate, tmp_path / "subordinate.pem") == []


SAMPLE_NAMES = {"dns": "www.example.org", "email": "max@example.org"}
SUBJECT = {"CN": "www.example.org", "O": "AINECA Tests"}
KEYS = {
    "ec": lambda: ec.generate_private_key(ec.SECP384R1()),
    "rsa": lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072),
    "ml-dsa": mldsa.MLDSA65PrivateKey.generate,
}


def _issue(
    store: SoftwareKeyStore,
    hierarchy: Hierarchy,
    spec: profiles.ProfileSpec,
    public_key: Any,
    *,
    named: bool = True,
) -> x509.Certificate:
    _root, issuer_key, issuer = hierarchy
    subject = {a: SUBJECT[a] for a in spec.subject} if named else {}
    san = {k: (SAMPLE_NAMES[k],) for k, rule in spec.san.items() if rule == "required"}
    return certs.issue(
        store,
        issuer_key,
        issuer,
        spec,
        public_key,
        identity=Identity(subject, san),
        days=spec.default_days,
        addresses=Addresses(
            crl="http://pki.example.org/pki/crl/issuing.crl",
            issuer="http://pki.example.org/pki/ca/issuing.crt",
            ocsp="http://pki.example.org/pki/ocsp",
        ),
    )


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
    certificate = _issue(store, hierarchy, spec, KEYS[kind]().public_key())
    assert _lint(zlint, certificate, tmp_path / "certificate.pem") == []


def test_a_certificate_without_a_subject_lints_clean(
    store: SoftwareKeyStore, hierarchies: dict[str, Hierarchy], zlint: str, tmp_path: Path
) -> None:
    """Its alternative names are then critical."""
    spec = profiles.parse({**templates.content("tls-server"), "title": "x"})
    key = KEYS["ec"]().public_key()
    certificate = _issue(store, hierarchies["classical"], spec, key, named=False)
    assert certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).critical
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


def _pkilint(command: str, path: Path, *more: str) -> list[str]:
    """Run a pkilint program on a file and return its findings."""
    tool = str(Path(sys.executable).parent / command)
    arguments = [tool, "lint", *more, "-s", "NOTICE", "-f", "JSON", str(path)]
    result = subprocess.run(arguments, capture_output=True, text=True, check=False)
    assert result.stdout, result.stderr
    return [
        f"pkilint {finding['code']} at {found['node_path']}"
        for found in json.loads(result.stdout)["results"]
        for finding in found["finding_descriptions"]
    ]


def _now() -> datetime.datetime:
    """The time when a test asks, to the second."""
    return datetime.datetime.now(datetime.UTC).replace(microsecond=0)


def _revoked(now: datetime.datetime) -> list[Entry]:
    return [Entry(0xA1, now, "key_compromise"), Entry(0xA2, now, "unspecified")]


@pytest.mark.parametrize("kind", CA_KEYS)
def test_crls_lint_clean(
    store: SoftwareKeyStore, hierarchies: dict[str, Hierarchy], tmp_path: Path, kind: str
) -> None:
    _root, key, issuer = hierarchies[kind]
    now = _now()
    end = now + datetime.timedelta(days=7)
    for listed in (_revoked(now), []):
        crl = status.make_crl(
            store, key, issuer, listed, number=1, this_update=now, next_update=end
        )
        path = tmp_path / "ca.crl"
        path.write_bytes(crl.public_bytes(Encoding.PEM))
        assert _pkilint("lint_crl", path, "-t", "CRL", "-p", "PKIX") == []


@pytest.mark.parametrize(
    "algorithm", [KeyAlgorithm.EC_P384, KeyAlgorithm.RSA_3072, KeyAlgorithm.ML_DSA_65], ids=str
)
def test_ocsp_responses_lint_clean(
    store: SoftwareKeyStore,
    hierarchies: dict[str, Hierarchy],
    zlint: str,
    tmp_path: Path,
    algorithm: KeyAlgorithm,
) -> None:
    """The OCSP key's certificate, and answers for a valid and a revoked one."""
    kind = "ml-dsa" if algorithm is KeyAlgorithm.ML_DSA_65 else "classical"
    _root, issuer_key, issuer = hierarchies[kind]
    key = store.generate_key(f"ocsp {algorithm}", algorithm)
    now = _now()
    end = now + datetime.timedelta(days=30)
    responder = status.certify_responder(
        store, issuer_key, issuer, store.public_key(key), not_before=now, not_after=end
    )
    assert _lint(zlint, responder, tmp_path / "responder.pem") == []
    for name in HASHES:
        for revoked in (None, _revoked(now)[0]):
            path = tmp_path / "response.der"
            path.write_bytes(
                status.sign_response(
                    store,
                    key,
                    responder,
                    issuer.public_bytes(Encoding.DER),
                    algorithm=name,
                    serial=0xA1,
                    revoked=revoked,
                    this_update=now,
                    next_update=now + datetime.timedelta(days=1),
                )
            )
            assert _pkilint("lint_ocsp_response", path) == []
