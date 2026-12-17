# SPDX-License-Identifier: GPL-3.0-or-later
"""CA certificates for tests, made without a key store."""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.serialization import Encoding


@dataclass
class TestCA:
    """A CA and its key."""

    __test__ = False
    certificate: x509.Certificate
    key: Any

    @property
    def pem(self) -> bytes:
        return self.certificate.public_bytes(Encoding.PEM)


def make_ca(
    name: str,
    issuer: TestCA | None = None,
    *,
    key: Any = None,
    path_length: int | None = None,
    ca: bool = True,
    days: int = 365,
    digest: Any = None,
    age: int = 2,
    identifier: bytes = b"",
    crl_sign: bool = True,
    extra: tuple[tuple[x509.ExtensionType, bool], ...] = (),
) -> TestCA:
    """Make a root, or a CA signed by ``issuer``."""
    key = key or ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name.from_rfc4514_string(f"CN={name},O=AINECA Tests,C=FR")
    signer = issuer.key if issuer else key
    start = datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=age)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.certificate.subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=days))
        .add_extension(
            x509.BasicConstraints(ca=ca, path_length=path_length if ca else None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca and crl_sign,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier(identifier)
            if identifier
            else x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
    )
    for value, critical in extra:
        builder = builder.add_extension(value, critical=critical)
    if isinstance(signer, mldsa.MLDSA65PrivateKey | mldsa.MLDSA87PrivateKey):
        return TestCA(builder.sign(signer, None), key)
    return TestCA(builder.sign(signer, digest or hashes.SHA384()), key)
