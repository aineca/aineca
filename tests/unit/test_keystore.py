# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import pytest

from aineca.keystore import (
    KeyAlgorithm,
    KeyHandle,
    KeyStore,
    MechanismError,
    SignatureMechanism,
    check_label,
    check_mechanism,
)


def test_interface_is_abstract() -> None:
    with pytest.raises(TypeError):
        KeyStore()  # type: ignore[abstract]


def test_floor_only() -> None:
    names = {algorithm.value for algorithm in KeyAlgorithm}
    assert names == {
        "ec-p384", "ec-p521", "rsa-3072", "rsa-4096", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
    }  # fmt: skip
    assert not any("p256" in name or "2048" in name for name in names)


def test_families() -> None:
    assert {a.family for a in KeyAlgorithm} == {"ec", "rsa", "ml-dsa"}
    assert {m.family for m in SignatureMechanism} == {"ec", "rsa", "ml-dsa"}
    assert KeyAlgorithm.ML_DSA_87.family == "ml-dsa"


def test_check_mechanism() -> None:
    key = KeyHandle("s", "00" * 16, "k", KeyAlgorithm.RSA_3072)
    check_mechanism(key, SignatureMechanism.RSA_PSS_SHA384)
    with pytest.raises(MechanismError):
        check_mechanism(key, SignatureMechanism.ECDSA_SHA384)


@pytest.mark.parametrize("label", ["Root CA", "Racine \u2013 ML-DSA-87", "x" * 128])
def test_valid_labels(label: str) -> None:
    assert check_label(label) == label


class _Fake(KeyStore):
    name = "fake"

    def __init__(self) -> None:
        self.calls: list[object] = []

    @property
    def is_open(self) -> bool:
        return bool(self.calls) and self.calls[-1] != "close"

    def open(self, secret: bytes | None) -> None:
        self.calls.append(("open", secret))

    def close(self) -> None:
        self.calls.append("close")

    def generate_key(self, label: str, algorithm: KeyAlgorithm) -> KeyHandle:
        return KeyHandle(self.name, "01", label, algorithm)

    def list_keys(self) -> list[KeyHandle]:
        return []

    def get_key(self, key_id: str) -> KeyHandle:
        return KeyHandle(self.name, key_id, "x", KeyAlgorithm.EC_P384)

    def public_key(self, key: KeyHandle) -> bytes:
        return b""

    def sign(self, key: KeyHandle, data: bytes, mechanism: SignatureMechanism) -> bytes:
        return b""

    def _destroy_key(self, key: KeyHandle) -> None:
        self.calls.append(("destroy", key.key_id))


def test_session_opens_and_closes() -> None:
    store = _Fake()

    def use() -> None:
        with store.session(b"pin") as opened:
            assert opened.is_open
            raise RuntimeError

    with pytest.raises(RuntimeError):
        use()
    assert store.calls == [("open", b"pin"), "close"]
    assert not store.is_open
