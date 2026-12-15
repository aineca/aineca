# SPDX-License-Identifier: GPL-3.0-or-later
"""The PKCS#11 key store on SoftHSMv2: the shared contract, then token rules."""

from __future__ import annotations

from collections.abc import Iterator

import pkcs11
import pytest
from pkcs11 import Attribute, KeyType, ObjectClass
from pkcs11.util.ec import encode_named_curve_parameters

from aineca.keystore import (
    CorruptKeyError,
    KeyAlgorithm,
    KeyStore,
    KeyStoreError,
    SecretRequiredError,
    WrongSecretError,
)
from aineca.keystore.pkcs11 import Pkcs11KeyStore
from tests.keystore_contract import KeyStoreContract, Populated, Reopen
from tests.softhsm import PIN, SoftHsm, softhsm

__all__ = ["softhsm"]  # the session fixture, imported for pytest


def _wipe(hsm: SoftHsm, label: str) -> None:
    token = pkcs11.lib(hsm.module).get_token(token_label=label)
    with token.open(rw=True, user_pin=PIN.decode()) as session:
        for item in list(session.get_objects()):
            item.destroy()


def _store(hsm: SoftHsm, label: str) -> Pkcs11KeyStore:
    return Pkcs11KeyStore(f"pkcs11-{label}", hsm.module, label)


class TestPkcs11KeyStoreContract(KeyStoreContract):
    @pytest.fixture(scope="class")
    @classmethod
    def populated(cls, softhsm: SoftHsm) -> Iterator[Populated]:
        _wipe(softhsm, "populated")
        store = _store(softhsm, "populated")
        store.open(PIN)
        keys = {
            algorithm: store.generate_key(f"key {algorithm}", algorithm)
            for algorithm in sorted(store.supported_algorithms())
        }
        yield store, keys
        store.close()

    @pytest.fixture
    def fresh(self, softhsm: SoftHsm) -> Iterator[KeyStore]:
        _wipe(softhsm, "fresh")
        store = _store(softhsm, "fresh")
        store.open(PIN)
        yield store
        store.close()

    @pytest.fixture
    def reopen(self, softhsm: SoftHsm) -> Iterator[Reopen]:
        opened: list[KeyStore] = []

        def _reopen(store: KeyStore) -> KeyStore:
            store.close()
            again = _store(softhsm, "fresh")
            again.open(PIN)
            opened.append(again)
            return again

        yield _reopen
        for store in opened:
            store.close()


# Logging in


def test_pin_rules(softhsm: SoftHsm) -> None:
    store = _store(softhsm, "fresh")
    for missing in (None, b""):
        with pytest.raises(SecretRequiredError):
            store.open(missing)
    with pytest.raises(WrongSecretError):
        store.open(b"not-the-user-pin")
    assert not store.is_open
    store.open(PIN)
    assert store.is_open
    store.close()
    store.close()


def test_unknown_token(softhsm: SoftHsm) -> None:
    with pytest.raises(KeyStoreError, match="no token labelled 'nowhere'"):
        _store(softhsm, "nowhere").open(PIN)


def test_unusable_module(softhsm: SoftHsm) -> None:
    with pytest.raises(KeyStoreError, match="cannot open"):
        Pkcs11KeyStore("broken", softhsm.directory / "missing.so", "fresh").open(PIN)


def test_softhsm_holds_ec_and_rsa_only(softhsm: SoftHsm) -> None:
    """SoftHSMv2 2.6 has no ML-DSA: those keys stay in the software store."""
    _wipe(softhsm, "fresh")
    with _store(softhsm, "fresh").session(PIN) as store:
        assert store.supported_algorithms() == {
            KeyAlgorithm.EC_P384,
            KeyAlgorithm.EC_P521,
            KeyAlgorithm.RSA_3072,
            KeyAlgorithm.RSA_4096,
        }


def test_generated_keys_never_leave_the_token(softhsm: SoftHsm) -> None:
    _wipe(softhsm, "fresh")
    with _store(softhsm, "fresh").session(PIN) as store:
        handles = [
            store.generate_key("ec", KeyAlgorithm.EC_P384),
            store.generate_key("rsa", KeyAlgorithm.RSA_3072),
        ]
    token = pkcs11.lib(softhsm.module).get_token(token_label="fresh")
    with token.open(user_pin=PIN.decode()) as session:
        for handle in handles:
            private = session.get_key(
                object_class=ObjectClass.PRIVATE_KEY, id=bytes.fromhex(handle.key_id)
            )
            assert private[Attribute.TOKEN]
            assert private[Attribute.PRIVATE]
            assert private[Attribute.SENSITIVE]
            assert not private[Attribute.EXTRACTABLE]
            assert private[Attribute.NEVER_EXTRACTABLE]
            assert private[Attribute.LABEL] == handle.label
            with pytest.raises(pkcs11.PKCS11Error):
                private[
                    Attribute.VALUE
                    if handle.algorithm.family == "ec"
                    else Attribute.PRIVATE_EXPONENT
                ]


# Keys planted on the token by another tool refuse the whole store.


def _plant(hsm: SoftHsm, **private: object) -> None:
    """Generate a key on the "planted" token outside AINECA.

    Args:
        hsm: The SoftHSMv2.
        private: Changes to the private key template; ``curve`` picks the curve
            and ``public=False`` removes the public half.
    """
    _wipe(hsm, "planted")
    curve = str(private.pop("curve", "secp384r1"))
    keep_public = bool(private.pop("public", True))
    key_id = private.pop("id", b"\xaa" * 16)
    token = pkcs11.lib(hsm.module).get_token(token_label="planted")
    template = {Attribute.SENSITIVE: True, Attribute.EXTRACTABLE: False}
    template.update({Attribute[name.upper()]: value for name, value in private.items()})
    with token.open(rw=True, user_pin=PIN.decode()) as session:
        parameters = session.create_domain_parameters(
            KeyType.EC, {Attribute.EC_PARAMS: encode_named_curve_parameters(curve)}, local=True
        )
        public, _ = parameters.generate_keypair(
            store=True, id=key_id, label="planted", private_template=template
        )
        if not keep_public:
            public.destroy()


@pytest.mark.parametrize(
    ("planting", "message"),
    [
        ({"curve": "secp256r1"}, "may not hold"),
        ({"extractable": True}, "can be extracted"),
        ({"sensitive": False}, "can be extracted"),
        ({"public": False}, "no public key"),
        ({"id": b""}, "no identifier"),
    ],
    ids=["p256", "extractable", "not-sensitive", "no-public-half", "no-id"],
)
def test_planted_key_refused(softhsm: SoftHsm, planting: dict[str, object], message: str) -> None:
    _plant(softhsm, **planting)
    store = _store(softhsm, "planted")
    with pytest.raises(CorruptKeyError, match=message):
        store.open(PIN)
    assert not store.is_open


def test_planted_floor_key_is_accepted(softhsm: SoftHsm) -> None:
    """A conforming key made by another tool is listed like AINECA's own."""
    _plant(softhsm)
    with _store(softhsm, "planted").session(PIN) as store:
        [handle] = store.list_keys()
    assert (handle.key_id, handle.label, handle.algorithm) == (
        "aa" * 16,
        "planted",
        KeyAlgorithm.EC_P384,
    )
