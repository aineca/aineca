# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import pytest

from aineca.keystore import KeyAlgorithm, KeyHandle, KeyStore, SignatureMechanism


def test_interface_is_abstract() -> None:
    with pytest.raises(TypeError):
        KeyStore()  # type: ignore[abstract]


def test_floor_only() -> None:
    names = {algorithm.value for algorithm in KeyAlgorithm}
    assert names == {
        "ec-p384", "ec-p521", "rsa-3072", "rsa-4096", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
    }  # fmt: skip
    assert not any("p256" in name or "2048" in name for name in names)


class _Fake(KeyStore):
    name = "fake"

    def __init__(self) -> None:
        self.calls: list[str] = []

    def open(self) -> None:
        self.calls.append("open")

    def close(self) -> None:
        self.calls.append("close")

    def generate_key(self, label: str, algorithm: KeyAlgorithm) -> KeyHandle:
        return KeyHandle(self.name, "01", label, algorithm)

    def list_keys(self) -> list[KeyHandle]:
        return []

    def public_key(self, key: KeyHandle) -> bytes:
        return b""

    def sign(self, key: KeyHandle, data: bytes, mechanism: SignatureMechanism) -> bytes:
        return b""


def test_context_manager_opens_and_closes() -> None:
    store = _Fake()
    with store as opened:
        handle = opened.generate_key("ca", KeyAlgorithm.EC_P384)
    assert store.calls == ["open", "close"]
    assert handle == KeyHandle("fake", "01", "ca", KeyAlgorithm.EC_P384)
