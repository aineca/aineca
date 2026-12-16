# SPDX-License-Identifier: GPL-3.0-or-later
"""The key store interface.

A key store holds private keys and performs signatures with them. Only the
signer process may open one: web workers never import this package (ADR 0006).

The interface is shaped by PKCS#11 so that both backends fit it:

* the software key store (:mod:`aineca.keystore.software`), with keys
  encrypted under a passphrase (ADR 0022, 0023);
* PKCS#11 tokens (:mod:`aineca.keystore.pkcs11`), through python-pkcs11,
  starting with SoftHSMv2.

A store is opened with its secret (a PKCS#11 user PIN, or the software store's
passphrase), which the caller reads from a file or the environment. While open
it signs; :meth:`KeyStore.close` forgets the secret and every unlocked key.

Algorithms below the cryptographic floor (ADR 0003) cannot be named here, and
each backend checks the keys it loads against the floor.
"""

from __future__ import annotations

import abc
import contextlib
import enum
import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Protocol, Self

from aineca.cryptofloor import BelowFloorError, KeyAlgorithm

__all__ = [
    "AuditSink",
    "BelowFloorError",
    "CorruptKeyError",
    "DestroyRefusedError",
    "KeyAlgorithm",
    "KeyEvent",
    "KeyHandle",
    "KeyNotFoundError",
    "KeyStore",
    "KeyStoreClosedError",
    "KeyStoreError",
    "MechanismError",
    "SecretRequiredError",
    "SignatureMechanism",
    "UnprotectedStoreError",
    "UnsupportedAlgorithmError",
    "WeakSecretError",
    "WrongSecretError",
    "check_label",
    "check_mechanism",
    "default_mechanism",
]


class SignatureMechanism(enum.StrEnum):
    """Signature schemes, named after their PKCS#11 mechanisms.

    The data given to :meth:`KeyStore.sign` is the message itself: the store
    hashes it as the mechanism says. RSA-PSS uses MGF1 with the same hash and a
    salt as long as the hash (RFC 4055). ML-DSA is pure ML-DSA with an empty
    context, as X.509 certificates and CRLs use it.
    """

    ECDSA_SHA384 = "ecdsa-sha384"
    ECDSA_SHA512 = "ecdsa-sha512"
    RSA_PSS_SHA384 = "rsa-pss-sha384"
    RSA_PKCS1_SHA384 = "rsa-pkcs1-sha384"
    ML_DSA = "ml-dsa"

    @property
    def family(self) -> str:
        """The key family the mechanism signs with: ``ec``, ``rsa`` or ``ml-dsa``."""
        if self.value.startswith("ecdsa-"):
            return "ec"
        if self.value.startswith("rsa-"):
            return "rsa"
        return "ml-dsa"


@dataclass(frozen=True, slots=True)
class KeyHandle:
    """A reference to a private key inside a key store; never the key itself.

    Attributes:
        store: The key store's name.
        key_id: The backend's identifier: 32 hexadecimal digits, the PKCS#11
            ``CKA_ID`` or the software key store's file stem.
        label: A human-readable label (PKCS#11 ``CKA_LABEL``).
        algorithm: The key's algorithm.
    """

    store: str
    key_id: str
    label: str
    algorithm: KeyAlgorithm


class KeyStoreError(RuntimeError):
    """Raised by a key store when an operation fails."""


class KeyStoreClosedError(KeyStoreError):
    """The store must be opened first."""


class SecretRequiredError(KeyStoreError):
    """The store needs a passphrase or PIN, and none was given."""


class WrongSecretError(KeyStoreError):
    """The passphrase or PIN is wrong."""


class WeakSecretError(KeyStoreError, ValueError):
    """The passphrase is too short (16 characters outside demo mode)."""


class UnprotectedStoreError(KeyStoreError):
    """An unprotected (demo) store was used outside demo mode."""


class KeyNotFoundError(KeyStoreError):
    """No key with this identifier is in the store."""


class MechanismError(KeyStoreError):
    """The mechanism does not fit the key's algorithm."""


class UnsupportedAlgorithmError(KeyStoreError):
    """The store cannot hold keys of this algorithm (a token without ML-DSA)."""


class CorruptKeyError(KeyStoreError):
    """A stored key is damaged, altered, or not what its metadata says."""


class DestroyRefusedError(KeyStoreError):
    """A key destruction was not confirmed, or could not be audited."""


@dataclass(frozen=True, slots=True)
class KeyEvent:
    """A key life-cycle event, for the audit log.

    Attributes:
        action: What happened (``destroy``).
        outcome: ``requested`` before the operation, then ``done`` or ``failed``.
        key: The key concerned.
        public_key_sha256: Hexadecimal SHA-256 of its DER SubjectPublicKeyInfo,
            which identifies the key in certificates after it is gone.
        reason: Why, as the operator stated it.
    """

    action: str
    outcome: str
    key: KeyHandle
    public_key_sha256: str
    reason: str


class AuditSink(Protocol):
    """Where key events are recorded: the audit log, in the signer."""

    def record(self, event: KeyEvent) -> None:
        """Record an event durably; raise if it cannot be recorded.

        Args:
            event: The event.
        """


_LABEL = re.compile(r"[^\x00-\x1f\x7f]{1,128}")


def check_label(label: str) -> str:
    """Validate a key label.

    Args:
        label: The label.

    Returns:
        The label, unchanged.

    Raises:
        ValueError: If it is empty, longer than 128 characters, or holds
            control characters.
    """
    if not _LABEL.fullmatch(label):
        raise ValueError("a key label has 1 to 128 characters and no control characters")
    return label


def check_mechanism(key: KeyHandle, mechanism: SignatureMechanism) -> None:
    """Check that a mechanism can sign with a key.

    Args:
        key: The key.
        mechanism: The signature scheme.

    Raises:
        MechanismError: If the mechanism is for another key family.
    """
    if mechanism.family != key.algorithm.family:
        raise MechanismError(f"{mechanism} cannot sign with a {key.algorithm} key")


def default_mechanism(algorithm: KeyAlgorithm) -> SignatureMechanism:
    """Return the mechanism AINECA signs with for a key type.

    ECDSA with SHA-384 (SHA-512 for P-521), RSA PKCS#1 v1.5 with SHA-384 (what
    X.509 verifiers accept most widely), and pure ML-DSA.

    Args:
        algorithm: The key type.

    Returns:
        The mechanism.
    """
    match algorithm.family:
        case "ec":
            if algorithm is KeyAlgorithm.EC_P521:
                return SignatureMechanism.ECDSA_SHA512
            return SignatureMechanism.ECDSA_SHA384
        case "rsa":
            return SignatureMechanism.RSA_PKCS1_SHA384
    return SignatureMechanism.ML_DSA


class KeyStore(abc.ABC):
    """A store of private keys that signs without ever exporting them.

    Attributes:
        name: The store's name, which every :class:`KeyHandle` repeats.
    """

    name: str

    @property
    @abc.abstractmethod
    def is_open(self) -> bool:
        """Whether the store is open."""

    @abc.abstractmethod
    def open(self, secret: bytes | None) -> None:
        """Log in to the store.

        Args:
            secret: The passphrase or user PIN. ``None`` is accepted only by
                stores without one: a demo software store, in demo mode.

        Raises:
            SecretRequiredError: If the store needs a secret and none is given.
            WrongSecretError: If the secret is wrong.
            UnprotectedStoreError: If the store is unprotected and demo mode
                is off.
        """

    @abc.abstractmethod
    def close(self) -> None:
        """Log out, and forget the secret and every unlocked key."""

    @abc.abstractmethod
    def supported_algorithms(self) -> frozenset[KeyAlgorithm]:
        """Tell which algorithms the store can generate and sign with.

        Returns:
            The algorithms; for a PKCS#11 token, those its mechanisms allow.
        """

    @abc.abstractmethod
    def generate_key(self, label: str, algorithm: KeyAlgorithm) -> KeyHandle:
        """Generate a non-exportable key pair in the store.

        Args:
            label: The label to give the key (see :func:`check_label`).
            algorithm: The key's algorithm.

        Returns:
            A handle to the new private key.

        Raises:
            UnsupportedAlgorithmError: If the store cannot hold the algorithm.
        """

    @abc.abstractmethod
    def peek_keys(self) -> list[tuple[str, str]]:
        """Read the keys' identifiers and labels without opening the store.

        For shell completion only: nothing is checked, and no key becomes
        usable. Needs only the access the signer user has to the store.

        Returns:
            ``(key id, label)`` pairs.

        Raises:
            KeyStoreError: If the store cannot be read.
        """

    @abc.abstractmethod
    def peek_public_keys(self) -> list[tuple[str, bytes]]:
        """Read the labels and public keys without opening the store.

        A CA's signer learns here which OCSP keys it may certify (ADR 0033):
        from the store itself, on this machine, not from the database. No key
        becomes usable.

        Returns:
            ``(label, DER SubjectPublicKeyInfo)`` pairs.

        Raises:
            KeyStoreError: If the store cannot be read.
        """

    @abc.abstractmethod
    def list_keys(self) -> list[KeyHandle]:
        """List the private keys in the store.

        Returns:
            Handles to every key, ordered by label then identifier.
        """

    @abc.abstractmethod
    def get_key(self, key_id: str) -> KeyHandle:
        """Find a key by its identifier.

        Args:
            key_id: The identifier.

        Returns:
            The key's handle.

        Raises:
            KeyNotFoundError: If no such key is in the store.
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
            data: The message to sign; the store hashes it as the mechanism says.
            mechanism: The signature scheme.

        Returns:
            The signature, encoded as X.509 expects it for the scheme (a DER
            ``Ecdsa-Sig-Value`` for ECDSA).

        Raises:
            MechanismError: If the mechanism does not fit the key.
            KeyNotFoundError: If the key is not in this store.
        """

    def destroy_key(self, key: KeyHandle, *, confirm: str, reason: str, audit: AuditSink) -> None:
        """Destroy a key for good. There is no undo, and never any export.

        The caller confirms by repeating the key's identifier. The audit sink
        records the request before anything is destroyed (if it cannot, nothing
        is), then the outcome.

        Args:
            key: The key to destroy.
            confirm: The key's identifier, typed again by the operator.
            reason: Why the key is destroyed; it goes to the audit log.
            audit: Where to record the events.

        Raises:
            DestroyRefusedError: If the confirmation does not match, the reason
                is empty, or the request could not be recorded.
            KeyNotFoundError: If the key is not in this store.
        """
        if confirm != key.key_id:
            raise DestroyRefusedError("the confirmation does not match the key identifier")
        if not reason.strip():
            raise DestroyRefusedError("a reason is required to destroy a key")
        fingerprint = hashlib.sha256(self.public_key(key)).hexdigest()

        def event(outcome: str) -> KeyEvent:
            return KeyEvent("destroy", outcome, key, fingerprint, reason)

        try:
            audit.record(event("requested"))
        except Exception as exc:
            raise DestroyRefusedError("the destruction request could not be audited") from exc
        try:
            self._destroy_key(key)
        except BaseException:
            audit.record(event("failed"))
            raise
        audit.record(event("done"))

    @abc.abstractmethod
    def _destroy_key(self, key: KeyHandle) -> None:
        """Delete a key from the store; :meth:`destroy_key` has checked and audited.

        Args:
            key: The key, known to be in this store.
        """

    @contextlib.contextmanager
    def session(self, secret: bytes | None) -> Iterator[Self]:
        """Open the store for the length of a ``with`` block.

        Args:
            secret: As for :meth:`open`.

        Yields:
            The open store.
        """
        self.open(secret)
        try:
            yield self
        finally:
            self.close()
