# SPDX-License-Identifier: GPL-3.0-or-later
"""Time-based one-time passwords (RFC 6238), as authenticator apps expect them.

SHA-1, six digits, 30-second steps: the only parameters every application
supports. The seed is stored encrypted with a key derived from the
application's secret key.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
import time
import urllib.parse
from typing import Final

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

STEP: Final = 30
DIGITS: Final = 6
# One step either side, for clock drift.
WINDOW: Final = 1
SEED_BYTES: Final = 20
_INFO: Final = b"AINECA TOTP seed v1"


def new_seed() -> bytes:
    """A random seed (160 bits, RFC 4226 recommendation)."""
    return os.urandom(SEED_BYTES)


def seed_text(seed: bytes) -> str:
    """The seed in base 32, for manual entry.

    Args:
        seed: The seed.

    Returns:
        Base 32 without padding, in groups of four.
    """
    text = base64.b32encode(seed).decode().rstrip("=")
    return " ".join(text[i : i + 4] for i in range(0, len(text), 4))


def provisioning_uri(seed: bytes, username: str, issuer: str) -> str:
    """The ``otpauth://`` URI that applications read from a QR code.

    Args:
        seed: The seed.
        username: The account name shown by the application.
        issuer: The service name shown by the application.

    Returns:
        The URI.
    """
    label = urllib.parse.quote(f"{issuer}:{username}")
    query = urllib.parse.urlencode(
        {
            "secret": base64.b32encode(seed).decode().rstrip("="),
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": DIGITS,
            "period": STEP,
        }
    )
    return f"otpauth://totp/{label}?{query}"


def code_at(seed: bytes, step: int) -> str:
    """The code for one time step (RFC 4226 HOTP).

    Args:
        seed: The seed.
        step: The time step.

    Returns:
        The code, zero-padded.
    """
    digest = hmac.new(seed, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**DIGITS).zfill(DIGITS)


def current_step(now: float | None = None) -> int:
    """The current time step.

    Args:
        now: Seconds since the epoch; the current time when omitted.

    Returns:
        The step.
    """
    return int((time.time() if now is None else now) // STEP)


def match(seed: bytes, code: str, last_step: int, now: float | None = None) -> int | None:
    """Check a code, refusing any step already used.

    Args:
        seed: The seed.
        code: The code typed; spaces are ignored.
        last_step: The last step accepted for this seed.
        now: Seconds since the epoch, for tests.

    Returns:
        The step that matched, to store as the new last step, or None.
    """
    code = code.replace(" ", "")
    if len(code) != DIGITS or not (code.isascii() and code.isdigit()):
        return None
    step = current_step(now)
    found = None
    for candidate in range(step - WINDOW, step + WINDOW + 1):
        if candidate > last_step and hmac.compare_digest(code_at(seed, candidate), code):
            found = candidate
    return found


def _key(secret_key: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_INFO).derive(
        secret_key.encode()
    )


def seal(seed: bytes, secret_key: str, user_id: int) -> bytes:
    """Encrypt a seed for storage, bound to its account.

    Args:
        seed: The seed.
        secret_key: The application's secret key.
        user_id: The account it belongs to.

    Returns:
        Nonce and ciphertext.
    """
    nonce = os.urandom(12)
    return nonce + AESGCM(_key(secret_key)).encrypt(nonce, seed, str(user_id).encode())


def unseal(sealed: bytes, secret_key: str, user_id: int) -> bytes:
    """Decrypt a stored seed.

    Args:
        sealed: Nonce and ciphertext.
        secret_key: The application's secret key.
        user_id: The account it belongs to.

    Returns:
        The seed.

    Raises:
        cryptography.exceptions.InvalidTag: If the secret key changed or the
            value was altered.
    """
    return AESGCM(_key(secret_key)).decrypt(sealed[:12], sealed[12:], str(user_id).encode())
