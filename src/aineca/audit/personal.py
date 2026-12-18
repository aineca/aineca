# SPDX-License-Identifier: GPL-3.0-or-later
"""Personal values that audit entries speak of, kept where they can be erased.

An entry cannot be changed, and GDPR asks that a person's data can be
pseudonymised (ADR 0019). So an account's e-mail address and display name do
not go into the chain: the entry holds a reference and an HMAC of the value
under a random key, and the value and its key go into
``audit_personal_values``. Once that row is erased, the entry tells nothing of
the value; while it is there, the HMAC shows whether it is the value recorded.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from aineca.models.audit import PersonalValue

REF: Final = "personal"
MAC: Final = "hmac_sha256"


def _mac(key: bytes, value: str) -> str:
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()


def hide(session: Session, value: Any, *, user_id: int | None) -> Any:
    """What an entry holds in place of a personal value.

    Args:
        session: The database session; the row goes with the entry's
            transaction.
        value: The value; anything but a non-empty string is kept as it is.
        user_id: The account the value belongs to.

    Returns:
        ``{"personal": <reference>, "hmac_sha256": <hex>}``, or ``value``.
    """
    if not isinstance(value, str) or not value:
        return value
    row = PersonalValue(ref=secrets.token_urlsafe(16), key=secrets.token_bytes(32), value=value)
    row.user_id = user_id
    session.add(row)
    return {REF: row.ref, MAC: _mac(row.key, value)}


def _is_hidden(value: Any) -> bool:
    return (
        isinstance(value, Mapping)
        and set(value) == {REF, MAC}
        and all(isinstance(value[k], str) for k in (REF, MAC))
    )


def _hidden(value: Any) -> Iterator[Mapping[str, str]]:
    if _is_hidden(value):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _hidden(item)
    elif isinstance(value, list):
        for item in value:
            yield from _hidden(item)


@dataclass(frozen=True)
class Shown:
    """A personal value an entry refers to, as its readers see it.

    Attributes:
        ref: The reference held in the entry.
        state: ``present``, ``erased`` (the row is gone) or ``altered`` (the
            row no longer holds the value recorded).
        value: The value when present, else ``None``.
    """

    ref: str
    state: str
    value: str | None


def reveal(session: Session, details: Mapping[str, Any]) -> list[Shown]:
    """The personal values an entry's details refer to, in order.

    The details themselves stay as stored: their hash is the chain's.

    Args:
        session: The database session.
        details: The entry's details.

    Returns:
        One item per reference.
    """
    refs = [item[REF] for item in _hidden(details)]
    if not refs:
        return []
    macs = {item[REF]: item[MAC] for item in _hidden(details)}
    rows = {
        row.ref: row
        for row in session.scalars(select(PersonalValue).where(PersonalValue.ref.in_(refs)))
    }
    shown = []
    for ref in dict.fromkeys(refs):
        row = rows.get(ref)
        if row is None:
            shown.append(Shown(ref, "erased", None))
        elif not hmac.compare_digest(_mac(row.key, row.value), macs[ref]):
            shown.append(Shown(ref, "altered", None))
        else:
            shown.append(Shown(ref, "present", row.value))
    return shown
