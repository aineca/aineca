# SPDX-License-Identifier: GPL-3.0-or-later
"""The audit chain's format: entry hashes, checkpoint statements, signatures.

Pure functions with no database, used by the web tier, the signer, the
offline key event log and the verifiers alike (ADR 0026).

An entry's hash is SHA-256 over a domain prefix and the canonical JSON of its
fields, the previous entry's hash included, so changing, removing or
reordering any entry changes every hash after it. A checkpoint is a statement
naming an entry and its hash, signed by the audit key in the signer: it fixes
the chain up to that entry, so that rewriting the database is detected even
by someone who recomputes every hash.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa

GENESIS: Final = bytes(32)
ENTRY_PREFIX: Final = b"AINECA audit entry v1\n"
CHECKPOINT_PREFIX: Final = b"AINECA audit checkpoint v1\n"
_MAX_DEPTH: Final = 50
_UNSTORABLE: Final = re.compile("[\0\ud800-\udfff]")
ENTRY_FIELDS: Final = ("seq", "time", "actor", "action", "outcome", "target", "details", "prev")


class AuditFormatError(ValueError):
    """A value cannot be written to the audit chain."""


def _check_value(value: Any, where: str, depth: int = 0) -> None:
    """Allow only JSON values that every reader encodes the same way.

    Floats are refused: their text form differs between encoders, and with it
    the hash.

    Args:
        value: The value.
        where: Its path, for the error message.
        depth: How many lists and objects hold it.

    Raises:
        AuditFormatError: If it holds a float or a non-JSON type, or too many
            levels: whoever verifies the chain must be able to read it.
    """
    if depth > _MAX_DEPTH:
        raise AuditFormatError("entry: too many levels")
    if isinstance(value, str) and _UNSTORABLE.search(value):
        raise AuditFormatError(f"{where}: a character that cannot be stored")
    if value is None or isinstance(value, bool | int | str):
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check_value(item, f"{where}[{index}]", depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise AuditFormatError(f"{where}: keys must be strings")
            _check_value(key, where, depth)
            _check_value(item, f"{where}.{key}", depth + 1)
        return
    raise AuditFormatError(f"{where}: {type(value).__name__} is not allowed in the audit chain")


def canonical(value: Mapping[str, Any]) -> bytes:
    """Encode a mapping as canonical JSON: sorted keys, no spaces, UTF-8.

    Args:
        value: The mapping.

    Returns:
        The encoding.

    Raises:
        AuditFormatError: If it holds a float or a non-JSON type.
    """
    _check_value(dict(value), "entry")
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def format_time(moment: datetime.datetime) -> str:
    """Write a time as the chain does: UTC, microseconds, ``Z``.

    Args:
        moment: An aware time.

    Returns:
        For example ``2026-12-15T09:30:00.123456Z``.

    Raises:
        AuditFormatError: If the time has no time zone.
    """
    if moment.tzinfo is None:
        raise AuditFormatError("audit times must carry a time zone")
    utc = moment.astimezone(datetime.UTC)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def now() -> datetime.datetime:
    """Return the current UTC time, at the microsecond the database keeps.

    Returns:
        The time.
    """
    return datetime.datetime.now(datetime.UTC)


def entry_hash(fields: Mapping[str, Any]) -> bytes:
    """Compute an entry's hash.

    Args:
        fields: ``seq``, ``time`` (as :func:`format_time` writes it),
            ``actor``, ``action``, ``outcome``, ``target``, ``details`` and
            ``prev`` (the previous hash, in hex).

    Returns:
        The SHA-256 digest.

    Raises:
        AuditFormatError: If a field is missing or extra, or a value is not
            allowed.
    """
    if set(fields) != set(ENTRY_FIELDS):
        raise AuditFormatError(f"an entry has exactly the fields {', '.join(ENTRY_FIELDS)}")
    return hashlib.sha256(ENTRY_PREFIX + canonical(fields)).digest()


def checkpoint_statement(
    seq: int, entry_hash_hex: str, time: str, previous_statement_sha256: str | None
) -> bytes:
    """Build the bytes the audit key signs for a checkpoint.

    The domain prefix keeps a checkpoint signature from ever being mistaken
    for a certificate or CRL signature (those sign DER, which starts with
    0x30).

    Args:
        seq: The last entry covered.
        entry_hash_hex: That entry's hash, in hex.
        time: When the checkpoint is made, as :func:`format_time` writes it.
        previous_statement_sha256: SHA-256 of the previous checkpoint's
            statement, in hex, or ``None`` for the first checkpoint.

    Returns:
        The statement.
    """
    return CHECKPOINT_PREFIX + canonical(
        {
            "seq": seq,
            "entry_hash": entry_hash_hex,
            "time": time,
            "previous": previous_statement_sha256,
        }
    )


def verify_signature(public_key_der: bytes, mechanism: str, data: bytes, signature: bytes) -> bool:
    """Check a signature made by a key store, with the public key alone.

    The mechanisms are those of :class:`aineca.keystore.SignatureMechanism`,
    named here as text so that the web tier, which never imports the key
    stores, can verify checkpoints.

    Args:
        public_key_der: The signer's SubjectPublicKeyInfo.
        mechanism: The mechanism's name, such as ``ecdsa-sha384`` or ``ml-dsa``.
        data: The signed message.
        signature: The signature.

    Returns:
        Whether the signature is valid.
    """
    try:
        public = serialization.load_der_public_key(public_key_der)
        match mechanism:
            case "ecdsa-sha384" | "ecdsa-sha512" if isinstance(public, ec.EllipticCurvePublicKey):
                digest = hashes.SHA384() if mechanism == "ecdsa-sha384" else hashes.SHA512()
                public.verify(signature, data, ec.ECDSA(digest))
            case "rsa-pkcs1-sha384" if isinstance(public, rsa.RSAPublicKey):
                public.verify(signature, data, padding.PKCS1v15(), hashes.SHA384())
            case "rsa-pss-sha384" if isinstance(public, rsa.RSAPublicKey):
                pss = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48)
                public.verify(signature, data, pss, hashes.SHA384())
            case "ml-dsa" if isinstance(
                public, mldsa.MLDSA44PublicKey | mldsa.MLDSA65PublicKey | mldsa.MLDSA87PublicKey
            ):
                public.verify(signature, data)
            case _:
                return False
    except (InvalidSignature, ValueError):
        return False
    return True
