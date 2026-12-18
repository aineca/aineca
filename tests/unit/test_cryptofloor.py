# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, rsa

from aineca.cryptofloor import (
    BelowFloorError,
    KeyAlgorithm,
    UnsupportedKeyError,
    check_floor,
    end_entity_key_type,
    key_algorithm,
)


def _rsa(bits: int) -> Callable[[], Any]:
    return lambda: rsa.generate_private_key(public_exponent=65537, key_size=bits)


HELD: list[tuple[Callable[[], Any], KeyAlgorithm]] = [
    (lambda: ec.generate_private_key(ec.SECP384R1()), KeyAlgorithm.EC_P384),
    (lambda: ec.generate_private_key(ec.SECP521R1()), KeyAlgorithm.EC_P521),
    (_rsa(3072), KeyAlgorithm.RSA_3072),
    (_rsa(4096), KeyAlgorithm.RSA_4096),
    (mldsa.MLDSA44PrivateKey.generate, KeyAlgorithm.ML_DSA_44),
    (mldsa.MLDSA65PrivateKey.generate, KeyAlgorithm.ML_DSA_65),
    (mldsa.MLDSA87PrivateKey.generate, KeyAlgorithm.ML_DSA_87),
]
BELOW: list[Callable[[], Any]] = [
    lambda: ec.generate_private_key(ec.SECP256R1()),
    lambda: ec.generate_private_key(ec.SECP256K1()),
    lambda: ec.generate_private_key(ec.BrainpoolP384R1()),
    _rsa(2048),
    _rsa(3070),
    ed25519.Ed25519PrivateKey.generate,
    ed448.Ed448PrivateKey.generate,
]


@pytest.mark.parametrize(("make", "algorithm"), HELD, ids=[a.value for _, a in HELD])
def test_keys_aineca_holds(make: Callable[[], Any], algorithm: KeyAlgorithm) -> None:
    public = make().public_key()
    check_floor(public)
    assert key_algorithm(public) is algorithm


@pytest.mark.parametrize(
    "make",
    BELOW,
    ids=["p256", "secp256k1", "brainpool384", "rsa2048", "rsa3070", "ed25519", "ed448"],
)
def test_below_the_floor(make: Callable[[], Any]) -> None:
    public = make().public_key()
    with pytest.raises(BelowFloorError):
        check_floor(public)
    with pytest.raises(BelowFloorError):
        key_algorithm(public)


@pytest.mark.parametrize("exponent", [3, 17, 65535, 2**256 + 1])
@pytest.mark.parametrize("bits", [3072, 2048])
def test_small_rsa_exponent_is_below_the_floor(bits: int, exponent: int) -> None:
    modulus = _rsa(bits)().public_key().public_numbers().n
    public = rsa.RSAPublicNumbers(exponent, modulus).public_key()
    with pytest.raises(BelowFloorError):
        check_floor(public)
    with pytest.raises(BelowFloorError, match="exponent"):
        end_entity_key_type(public)


def test_largest_rsa_exponent_meets_the_floor() -> None:
    modulus = _rsa(3072)().public_key().public_numbers().n
    check_floor(rsa.RSAPublicNumbers(2**256 - 1, modulus).public_key())


def test_large_rsa_meets_the_floor_but_is_not_held() -> None:
    public = rsa.generate_private_key(public_exponent=65537, key_size=3584).public_key()
    check_floor(public)
    with pytest.raises(UnsupportedKeyError):
        key_algorithm(public)
