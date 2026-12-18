# SPDX-License-Identifier: GPL-3.0-or-later
"""The cryptographic floor: which key types AINECA accepts (ADR 0003, 0017).

EC P-384 or larger, RSA 3072 bits or larger, and ML-DSA. This module holds no
key and touches no key store, so any part of AINECA may use it: the key stores
check every key they hold against it, and certificate profiles check end-entity
keys (ADR 0016).
"""

from __future__ import annotations

import enum

from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes


class KeyAlgorithm(enum.StrEnum):
    """Key types AINECA may hold: the cryptographic floor, and nothing below it."""

    EC_P384 = "ec-p384"
    EC_P521 = "ec-p521"
    RSA_3072 = "rsa-3072"
    RSA_4096 = "rsa-4096"
    ML_DSA_44 = "ml-dsa-44"
    ML_DSA_65 = "ml-dsa-65"
    ML_DSA_87 = "ml-dsa-87"

    @property
    def family(self) -> str:
        """The algorithm family: ``ec``, ``rsa`` or ``ml-dsa``."""
        return self.value.rsplit("-", 1)[0]


class LegacyKeyType(enum.StrEnum):
    """Key types below the floor that a profile may allow by exception (ADR 0016).

    They are for end-entity keys only: :class:`KeyAlgorithm` has no such
    member, so AINECA itself can never hold one. Nothing weaker exists here,
    so no exception can go lower.
    """

    EC_P256 = "ec-p256"
    RSA_2048 = "rsa-2048"


def hierarchy(algorithm: KeyAlgorithm | LegacyKeyType) -> str:
    """Name the hierarchy (ADR 0002) a key type belongs to.

    Args:
        algorithm: The key type.

    Returns:
        ``ml-dsa`` for ML-DSA keys, ``classical`` for EC and RSA keys.
    """
    return "ml-dsa" if algorithm.value.startswith("ml-dsa") else "classical"


class BelowFloorError(ValueError):
    """Raised for a key below the cryptographic floor."""


class UnsupportedKeyError(ValueError):
    """Raised for a key above the floor that AINECA does not hold (RSA-8192)."""


_FLOOR_CURVES = frozenset({"secp384r1", "secp521r1"})
_RSA_FLOOR_BITS = 3072
_RSA_MIN_EXPONENT = 65537
_RSA_EXPONENT_LIMIT = 2**256
_CURVES: dict[str, KeyAlgorithm] = {
    "secp384r1": KeyAlgorithm.EC_P384,
    "secp521r1": KeyAlgorithm.EC_P521,
}
_RSA_SIZES: dict[int, KeyAlgorithm] = {
    3072: KeyAlgorithm.RSA_3072,
    4096: KeyAlgorithm.RSA_4096,
}
_ML_DSA: tuple[tuple[type, KeyAlgorithm], ...] = (
    (mldsa.MLDSA44PublicKey, KeyAlgorithm.ML_DSA_44),
    (mldsa.MLDSA65PublicKey, KeyAlgorithm.ML_DSA_65),
    (mldsa.MLDSA87PublicKey, KeyAlgorithm.ML_DSA_87),
)


def check_floor(public_key: PublicKeyTypes) -> None:
    """Refuse a key below the floor: what end-entity keys must meet by default.

    Args:
        public_key: The key to check.

    Raises:
        BelowFloorError: If it is not EC on P-384 or P-521, RSA of 3072 bits or
            more, or ML-DSA.
    """
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        if public_key.curve.name not in _FLOOR_CURVES:
            raise BelowFloorError(f"EC curve {public_key.curve.name} is below the floor")
    elif isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < _RSA_FLOOR_BITS:
            raise BelowFloorError(f"RSA-{public_key.key_size} is below the floor")
        _check_exponent(public_key)
    elif not isinstance(public_key, tuple(kind for kind, _ in _ML_DSA)):
        raise BelowFloorError(f"{type(public_key).__name__} keys are below the floor")


def _check_exponent(public_key: rsa.RSAPublicKey) -> None:
    """Take RSA public exponents from 65537 to 2**256 - 1 only, as FIPS 186-5 does."""
    exponent = public_key.public_numbers().e
    if not _RSA_MIN_EXPONENT <= exponent < _RSA_EXPONENT_LIMIT:
        raise BelowFloorError("an RSA public exponent outside 65537 to 2**256 - 1 is refused")


def key_algorithm(public_key: PublicKeyTypes) -> KeyAlgorithm:
    """Tell which algorithm a key AINECA may hold is (CA, OCSP and audit keys).

    Args:
        public_key: The key.

    Returns:
        Its algorithm.

    Raises:
        BelowFloorError: If the key is below the floor.
        UnsupportedKeyError: If it meets the floor but is not a type AINECA
            holds (RSA sizes other than 3072 and 4096 bits).
    """
    check_floor(public_key)
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return _CURVES[public_key.curve.name]
    if isinstance(public_key, rsa.RSAPublicKey):
        found = _RSA_SIZES.get(public_key.key_size)
        if found is None:
            raise UnsupportedKeyError(
                f"AINECA holds RSA-3072 and RSA-4096 keys only, not RSA-{public_key.key_size}"
            )
        return found
    return next(algorithm for kind, algorithm in _ML_DSA if isinstance(public_key, kind))


_LEGACY_RSA_BITS = 2048


def end_entity_key_type(public_key: PublicKeyTypes) -> KeyAlgorithm | LegacyKeyType:
    """Tell the type of an end-entity key, for a profile to allow or refuse.

    Args:
        public_key: The key.

    Returns:
        Its type, on or below the floor.

    Raises:
        BelowFloorError: If the key is so weak that no exception covers it.
        UnsupportedKeyError: If it meets the floor but no profile can name it.
    """
    if isinstance(public_key, ec.EllipticCurvePublicKey) and public_key.curve.name == "secp256r1":
        return LegacyKeyType.EC_P256
    if isinstance(public_key, rsa.RSAPublicKey) and public_key.key_size == _LEGACY_RSA_BITS:
        _check_exponent(public_key)
        return LegacyKeyType.RSA_2048
    return key_algorithm(public_key)
