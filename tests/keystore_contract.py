# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests every key store backend must pass.

A backend's test module subclasses :class:`KeyStoreContract` and provides
three fixtures:

* ``populated``: class-scoped (a classmethod); an open store holding one key
  per algorithm it supports, with the handles by algorithm;
* ``fresh``: an open, empty store;
* ``reopen``: a function that closes a store and opens it again.
"""

from __future__ import annotations

import hashlib
import itertools
from collections.abc import Callable
from dataclasses import dataclass, field

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa

from aineca.cryptofloor import key_algorithm
from aineca.keystore import (
    DestroyRefusedError,
    KeyAlgorithm,
    KeyEvent,
    KeyHandle,
    KeyNotFoundError,
    KeyStore,
    KeyStoreClosedError,
    MechanismError,
    SignatureMechanism,
    UnsupportedAlgorithmError,
)

type Populated = tuple[KeyStore, dict[KeyAlgorithm, KeyHandle]]
type Reopen = Callable[[KeyStore], KeyStore]

MESSAGE = b"tbsCertificate stand-in: the bytes a CA signs"
PAIRS = [
    (algorithm, mechanism)
    for algorithm, mechanism in itertools.product(KeyAlgorithm, SignatureMechanism)
    if algorithm.family == mechanism.family
]
MISMATCHED = [
    (algorithm, mechanism)
    for algorithm, mechanism in itertools.product(KeyAlgorithm, SignatureMechanism)
    if algorithm.family != mechanism.family
]


def verify(spki: bytes, signature: bytes, data: bytes, mechanism: SignatureMechanism) -> None:
    """Verify a signature with the public key, as a relying party would.

    Args:
        spki: The DER SubjectPublicKeyInfo.
        signature: The signature.
        data: The signed message.
        mechanism: The scheme it was made with.
    """
    public = serialization.load_der_public_key(spki)
    if isinstance(public, ec.EllipticCurvePublicKey):
        digest: hashes.HashAlgorithm = (
            hashes.SHA384() if mechanism is SignatureMechanism.ECDSA_SHA384 else hashes.SHA512()
        )
        public.verify(signature, data, ec.ECDSA(digest))
    elif isinstance(public, rsa.RSAPublicKey):
        if mechanism is SignatureMechanism.RSA_PSS_SHA384:
            pss = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48)
            public.verify(signature, data, pss, hashes.SHA384())
        else:
            public.verify(signature, data, padding.PKCS1v15(), hashes.SHA384())
    else:
        assert isinstance(
            public, mldsa.MLDSA44PublicKey | mldsa.MLDSA65PublicKey | mldsa.MLDSA87PublicKey
        )
        public.verify(signature, data)


@dataclass
class RecordingAudit:
    """An audit sink that keeps events, and can be made to fail."""

    events: list[KeyEvent] = field(default_factory=list)
    broken: bool = False

    def record(self, event: KeyEvent) -> None:
        """Keep the event, or fail if broken.

        Args:
            event: The event.
        """
        if self.broken:
            raise OSError("audit log unavailable")
        self.events.append(event)


def _key(populated: Populated, algorithm: KeyAlgorithm) -> KeyHandle:
    store, keys = populated
    if algorithm not in store.supported_algorithms():
        pytest.skip(f"{type(store).__name__} on this token does not hold {algorithm} keys")
    return keys[algorithm]


class KeyStoreContract:
    """The behaviour shared by every backend."""

    @pytest.mark.parametrize(("algorithm", "mechanism"), PAIRS, ids=str)
    def test_signature_verifies(
        self, populated: Populated, algorithm: KeyAlgorithm, mechanism: SignatureMechanism
    ) -> None:
        store = populated[0]
        key = _key(populated, algorithm)
        signature = store.sign(key, MESSAGE, mechanism)
        verify(store.public_key(key), signature, MESSAGE, mechanism)
        with pytest.raises(InvalidSignature):
            verify(store.public_key(key), signature, MESSAGE + b"!", mechanism)

    @pytest.mark.parametrize("algorithm", list(KeyAlgorithm), ids=str)
    def test_public_key_is_of_its_algorithm(
        self, populated: Populated, algorithm: KeyAlgorithm
    ) -> None:
        store = populated[0]
        public = serialization.load_der_public_key(store.public_key(_key(populated, algorithm)))
        assert key_algorithm(public) is algorithm

    @pytest.mark.parametrize(("algorithm", "mechanism"), MISMATCHED, ids=str)
    def test_mechanism_must_fit_the_key(
        self, populated: Populated, algorithm: KeyAlgorithm, mechanism: SignatureMechanism
    ) -> None:
        store = populated[0]
        with pytest.raises(MechanismError):
            store.sign(_key(populated, algorithm), MESSAGE, mechanism)

    def test_list_and_get(self, populated: Populated) -> None:
        store, keys = populated
        listed = store.list_keys()
        assert set(keys.values()) <= set(listed)
        assert listed == sorted(listed, key=lambda handle: (handle.label, handle.key_id))
        for handle in keys.values():
            assert handle.store == store.name
            assert len(handle.key_id) == 32
            int(handle.key_id, 16)
            assert store.get_key(handle.key_id) == handle

    def test_unknown_key(self, populated: Populated) -> None:
        store, keys = populated
        with pytest.raises(KeyNotFoundError):
            store.get_key("00" * 16)
        foreign = KeyHandle("another-store", "00" * 16, "x", KeyAlgorithm.EC_P384)
        with pytest.raises(KeyNotFoundError):
            store.sign(foreign, MESSAGE, SignatureMechanism.ECDSA_SHA384)
        real = keys[KeyAlgorithm.EC_P384]
        relabelled = KeyHandle(real.store, real.key_id, real.label + " (forged)", real.algorithm)
        with pytest.raises(KeyNotFoundError):
            store.sign(relabelled, MESSAGE, SignatureMechanism.ECDSA_SHA384)

    @pytest.mark.parametrize("label", ["", "a\nb", "tab\there", "x" * 129])
    def test_invalid_labels(self, fresh: KeyStore, label: str) -> None:
        with pytest.raises(ValueError, match="label"):
            fresh.generate_key(label, KeyAlgorithm.EC_P384)

    def test_keys_survive_reopening(self, fresh: KeyStore, reopen: Reopen) -> None:
        handle = fresh.generate_key("Issuing CA 2026 \u2013 P-384", KeyAlgorithm.EC_P384)
        public = fresh.public_key(handle)
        store = reopen(fresh)
        assert store.list_keys() == [handle]
        assert store.public_key(handle) == public
        signature = store.sign(handle, MESSAGE, SignatureMechanism.ECDSA_SHA384)
        verify(public, signature, MESSAGE, SignatureMechanism.ECDSA_SHA384)

    def test_peek_keys_needs_no_secret(self, fresh: KeyStore) -> None:
        handle = fresh.generate_key("Issuing CA 2026 \u2013 P-384", KeyAlgorithm.EC_P384)
        public = fresh.public_key(handle)
        fresh.close()
        assert fresh.peek_keys() == [(handle.key_id, handle.label)]
        assert fresh.peek_public_keys() == [(handle.label, public)]
        assert not fresh.is_open

    def test_closed_store_refuses_everything(self, fresh: KeyStore) -> None:
        handle = fresh.generate_key("ocsp", KeyAlgorithm.EC_P384)
        fresh.close()
        assert not fresh.is_open
        for call in (
            fresh.list_keys,
            lambda: fresh.get_key(handle.key_id),
            lambda: fresh.public_key(handle),
            lambda: fresh.sign(handle, MESSAGE, SignatureMechanism.ECDSA_SHA384),
            lambda: fresh.generate_key("another", KeyAlgorithm.EC_P384),
        ):
            with pytest.raises(KeyStoreClosedError):
                call()

    def test_destroy_key(self, fresh: KeyStore, reopen: Reopen) -> None:
        doomed = fresh.generate_key("doomed", KeyAlgorithm.EC_P384)
        kept = fresh.generate_key("kept", KeyAlgorithm.EC_P384)
        fingerprint = hashlib.sha256(fresh.public_key(doomed)).hexdigest()
        audit = RecordingAudit()
        fresh.destroy_key(doomed, confirm=doomed.key_id, reason="ceremony aborted", audit=audit)
        assert [(e.action, e.outcome) for e in audit.events] == [
            ("destroy", "requested"),
            ("destroy", "done"),
        ]
        assert all(e.key == doomed and e.public_key_sha256 == fingerprint for e in audit.events)
        assert audit.events[0].reason == "ceremony aborted"
        assert fresh.list_keys() == [kept]
        with pytest.raises(KeyNotFoundError):
            fresh.sign(doomed, MESSAGE, SignatureMechanism.ECDSA_SHA384)
        assert reopen(fresh).list_keys() == [kept]

    @pytest.mark.parametrize(
        ("confirm", "reason"), [("wrong", "x"), ("", "x"), (None, ""), (None, "  ")]
    )
    def test_destroy_needs_confirmation_and_reason(
        self, fresh: KeyStore, confirm: str | None, reason: str
    ) -> None:
        key = fresh.generate_key("kept", KeyAlgorithm.EC_P384)
        audit = RecordingAudit()
        with pytest.raises(DestroyRefusedError):
            fresh.destroy_key(
                key, confirm=key.key_id if confirm is None else confirm, reason=reason, audit=audit
            )
        assert fresh.list_keys() == [key]
        assert audit.events == []

    def test_destroy_refused_without_audit(self, fresh: KeyStore) -> None:
        key = fresh.generate_key("kept", KeyAlgorithm.EC_P384)
        with pytest.raises(DestroyRefusedError, match="audited"):
            fresh.destroy_key(
                key, confirm=key.key_id, reason="r", audit=RecordingAudit(broken=True)
            )
        assert fresh.list_keys() == [key]

    def test_destroy_unknown_key(self, fresh: KeyStore) -> None:
        ghost = KeyHandle(fresh.name, "00" * 16, "ghost", KeyAlgorithm.EC_P384)
        audit = RecordingAudit()
        with pytest.raises(KeyNotFoundError):
            fresh.destroy_key(ghost, confirm=ghost.key_id, reason="r", audit=audit)
        assert audit.events == []

    def test_unsupported_algorithm_refused(self, fresh: KeyStore) -> None:
        missing = set(KeyAlgorithm) - fresh.supported_algorithms()
        if not missing:
            pytest.skip("the store holds every algorithm")
        for algorithm in sorted(missing):
            with pytest.raises(UnsupportedAlgorithmError):
                fresh.generate_key("unsupported", algorithm)
        assert fresh.list_keys() == []

    def test_supports_the_classical_floor(self, fresh: KeyStore) -> None:
        assert {KeyAlgorithm.EC_P384, KeyAlgorithm.RSA_3072} <= fresh.supported_algorithms()
