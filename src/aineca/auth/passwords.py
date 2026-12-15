# SPDX-License-Identifier: GPL-3.0-or-later
"""Password hashing with Argon2id (RFC 9106), as PHC strings."""

from __future__ import annotations

import os
from typing import Final

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

MIN_LENGTH: Final = 12
MAX_LENGTH: Final = 256
# RFC 9106 second recommended option (64 MiB), as for the key stores.
ITERATIONS: Final = 3
MEMORY_KIB: Final = 65536
LANES: Final = 4
# Verified when the user name is unknown, so that the answer takes as long.
_DUMMY: Final = (
    "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$"
    "Xkr4rNslLe6fCWJq9/unWAIm3uzXPlbrSoqUEfQWLgs"
)


class PasswordPolicyError(ValueError):
    """Raised for a password that the policy refuses."""


def check_policy(password: str, username: str) -> None:
    """Refuse passwords that are too short, too long, or the user name.

    With a second factor always required, length is the only rule (NIST SP
    800-63B): no forced mix of character classes.

    Args:
        password: The new password.
        username: The account's user name.

    Raises:
        PasswordPolicyError: If the password is refused.
    """
    if len(password) < MIN_LENGTH:
        raise PasswordPolicyError("short")
    if len(password) > MAX_LENGTH:
        raise PasswordPolicyError("long")
    if password.strip().casefold() == username.casefold():
        raise PasswordPolicyError("username")


def _kdf(memory_kib: int = MEMORY_KIB) -> Argon2id:
    return Argon2id(
        salt=os.urandom(16), length=32, iterations=ITERATIONS, lanes=LANES, memory_cost=memory_kib
    )


def hash_password(password: str) -> str:
    """Hash a password.

    Args:
        password: The password.

    Returns:
        The PHC string.
    """
    return _kdf().derive_phc_encoded(password.encode())


def verify_password(password: str, encoded: str) -> bool:
    """Check a password against its hash, in constant time.

    Args:
        password: The password typed.
        encoded: The stored PHC string; empty for an account not set up, which
            never matches (but takes as long).

    Returns:
        Whether it matches.
    """
    try:
        Argon2id.verify_phc_encoded(password.encode(), encoded or _DUMMY)
    except (InvalidKey, ValueError):
        return False
    return bool(encoded)
