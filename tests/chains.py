# SPDX-License-Identifier: GPL-3.0-or-later
"""Certificate chains made by the signer's own code, for programs to check."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from aineca import profiles
from aineca.cryptofloor import hierarchy
from aineca.keystore import KeyAlgorithm
from aineca.keystore.software import Argon2Parameters, SoftwareKeyStore
from aineca.profiles import templates
from aineca.profiles.identity import Identity
from aineca.revocation import Addresses
from aineca.signer import certificates as certs

FAST = Argon2Parameters(iterations=3, memory_kib=65536, lanes=1)
SECRET = b"correct horse battery staple"
HOST = "www.example.org"
# The key of each certificate for a server, by the CAs' key.
SERVER_KEYS: dict[KeyAlgorithm, Any] = {
    KeyAlgorithm.EC_P384: lambda: ec.generate_private_key(ec.SECP384R1()),
    KeyAlgorithm.RSA_3072: lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072),
    KeyAlgorithm.ML_DSA_87: mldsa.MLDSA65PrivateKey.generate,
}


@dataclass(frozen=True)
class Chain:
    """A root, the CA it certified, and a certificate for a server from that CA."""

    root: x509.Certificate
    issuing: x509.Certificate
    server: x509.Certificate
    key: Any

    def write(self, directory: Path) -> dict[str, Path]:
        """Write each part as PEM, and return their paths by name."""
        parts = {
            "root": self.root.public_bytes(Encoding.PEM),
            "issuing": self.issuing.public_bytes(Encoding.PEM),
            "server": self.server.public_bytes(Encoding.PEM),
            "chain": self.server.public_bytes(Encoding.PEM)
            + self.issuing.public_bytes(Encoding.PEM),
            "key": self.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
        }
        paths = {}
        for name, data in parts.items():
            path = directory / f"{name}.pem"
            path.write_bytes(data)
            paths[name] = path
        return paths


def make_store(directory: Path) -> SoftwareKeyStore:
    """A software key store, created in DIRECTORY; open it with SECRET."""
    SoftwareKeyStore.create("chains", directory, SECRET, kdf=FAST)
    return SoftwareKeyStore("chains", directory)


def make_chain(store: SoftwareKeyStore, algorithm: KeyAlgorithm) -> Chain:
    """A chain whose CAs hold keys of ALGORITHM, made in an open STORE."""

    def name(kind: str) -> x509.Name:
        return certs.parse_subject(f"CN={kind} {algorithm},O=AINECA Tests,C=FR")

    root_key = store.generate_key(f"root {algorithm}", algorithm)
    issuing_key = store.generate_key(f"issuing {algorithm}", algorithm)
    root = certs.create_root(store, root_key, name("Root"), 20)
    request = certs.create_request(store, issuing_key, name("Issuing"))
    issuing = certs.sign_subordinate(store, root_key, root, request, 10)
    content = templates.content("tls-server", (hierarchy(algorithm),))
    spec = profiles.parse({**content, "title": "server"})
    key = SERVER_KEYS[algorithm]()
    server = certs.issue(
        store,
        issuing_key,
        issuing,
        spec,
        key.public_key(),
        identity=Identity({"CN": HOST}, {"dns": (HOST,)}),
        days=spec.default_days,
        addresses=Addresses(
            crl="http://pki.example.org/pki/crl/issuing.crl",
            issuer="http://pki.example.org/pki/ca/issuing.crt",
            ocsp="http://pki.example.org/pki/ocsp",
        ),
    )
    return Chain(root, issuing, server, key)
