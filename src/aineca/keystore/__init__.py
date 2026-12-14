# SPDX-License-Identifier: GPL-3.0-or-later
"""The key store interface.

A key store holds private keys and performs signatures with them. Only the
signer process may open one: web workers never import a backend (see ADR 0006).

The interface is shaped by PKCS#11 so that both backends fit it:

* the software key store, with keys encrypted under a passphrase (ADR 0007);
* PKCS#11 tokens through python-pkcs11, starting with SoftHSMv2.

Both backends arrive in phase 1. Algorithms below the cryptographic floor
(ADR 0003) are not representable here at all.
"""

from __future__ import annotations

import abc
import enum
from dataclasses import dataclass


class KeyAlgorithm(enum.StrEnum):
    """Key types AINECA may hold: the cryptographic floor, and nothing below it."""

    EC_P384 = "ec-p384"
    EC_P521 = "ec-p521"
    RSA_3072 = "rsa-3072"
    RSA_4096 = "rsa-4096"
    ML_DSA_44 = "ml-dsa-44"
    ML_DSA_65 = "ml-dsa-65"
    ML_DSA_87 = "ml-dsa-87"


class SignatureMechanism(enum.StrEnum):
    """Signature schemes, named after their PKCS#11 mechanisms."""

    ECDSA_SHA384 = "ecdsa-sha384"
    ECDSA_SHA512 = "ecdsa-sha512"
    RSA_PSS_SHA384 = "rsa-pss-sha384"
    RSA_PKCS1_SHA384 = "rsa-pkcs1-sha384"
    ML_DSA = "ml-dsa"


@dataclass(frozen=True, slots=True)
class KeyHandle:
    """A reference to a private key inside a key store; never the key itself.

    Attributes:
        store: The key store's configured name.
        key_id: The backend's identifier (PKCS#11 ``CKA_ID`` in hex, or the
            software key store's file stem).
        label: A human-readable label (PKCS#11 ``CKA_LABEL``).
        algorithm: The key's algorithm.
    """

    store: str
    key_id: str
    label: str
    algorithm: KeyAlgorithm


class KeyStoreError(RuntimeError):
    """Raised by a key store when an operation fails."""


class KeyStore(abc.ABC):
    """A store of private keys that signs without ever exporting them."""

    name: str

    @abc.abstractmethod
    def open(self) -> None:
        """Log in to the store (PIN or passphrase from a file or the environment)."""

    @abc.abstractmethod
    def close(self) -> None:
        """Log out and release the store's resources."""

    @abc.abstractmethod
    def generate_key(self, label: str, algorithm: KeyAlgorithm) -> KeyHandle:
        """Generate a non-exportable key pair in the store.

        Args:
            label: The label to give the key.
            algorithm: The key's algorithm.

        Returns:
            A handle to the new private key.
        """

    @abc.abstractmethod
    def list_keys(self) -> list[KeyHandle]:
        """List the private keys in the store.

        Returns:
            Handles to every key.
        """

    @abc.abstractmethod
    def public_key(self, key: KeyHandle) -> bytes:
        """Return the public half of a key.

        Args:
            key: The key.

        Returns:
            The DER-encoded SubjectPublicKeyInfo.
        """

    @abc.abstractmethod
    def sign(self, key: KeyHandle, data: bytes, mechanism: SignatureMechanism) -> bytes:
        """Sign data with a key.

        Args:
            key: The key.
            data: The bytes to sign (the store hashes them as the mechanism says).
            mechanism: The signature scheme.

        Returns:
            The signature, in the encoding X.509 expects for the scheme.
        """

    def __enter__(self) -> KeyStore:
        self.open()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
