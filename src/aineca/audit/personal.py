# SPDX-License-Identifier: GPL-3.0-or-later
"""Personal values that audit entries speak of, kept where they can be erased.

An entry cannot be changed, and GDPR asks that a person's data can be
pseudonymised (ADR 0019). So an account's e-mail address and display name,
the subject and issuer of a client certificate, the names given to tokens
and security keys, and the mail server's login and sender address do not go
into the chain:
the entry holds a reference and an HMAC of the value under a random key, and
the value and its key go into ``audit_personal_values``. Once that row is
erased, the entry tells nothing of the value; while it is there, the HMAC
shows whether it is the value recorded.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from aineca.models.audit import PersonalValue

REF: Final = "personal"
MAC: Final = "hmac_sha256"
#: The fields kept apart, by action. In an entry's details, each is at the
#: top, as a value or ``{"before": ..., "after": ...}``, or inside a top
#: ``before`` and ``after``, as a setting's change has them. Only these
#: actions are looked into: the details of others, such as an imported log's
#: lines, are not this code's.
PLACES: Final[Mapping[str, tuple[str, ...]]] = {
    "user.create": ("display_name", "email"),
    "user.update": ("display_name", "email"),
    "user.email.confirm": ("display_name", "email"),
    # A setup link sent by e-mail: the address it went to.
    "user.setup-link.mail": ("email",),
    "auth.certificate.add": ("subject", "issuer"),
    "auth.certificate.remove": ("subject", "issuer"),
    # Names people give their tokens and security keys.
    "auth.token.create": ("name",),
    "auth.token.revoke": ("name",),
    "auth.factor.add": ("name",),
    "auth.factor.remove": ("name",),
    # The mail server's login and sender address, often a person's.
    "settings.change": ("username", "sender"),
}
#: Every field kept apart, as the table's ``field`` column allows them.
FIELDS: Final = (
    "display_name",
    "email",
    "subject",
    "issuer",
    "name",
    "username",
    "sender",
)
_REF_FORM: Final = re.compile(r"[A-Za-z0-9_-]{22}")
_MAC_FORM: Final = re.compile(r"[0-9a-f]{64}")
_WHEN: Final = ("before", "after")


def _mac(key: bytes, value: str) -> bytes:
    return hmac.new(key, value.encode(), hashlib.sha256).digest()


def hide(session: Session, field: str, value: Any, *, user_id: int | None) -> Any:
    """What an entry holds in place of a personal value.

    Args:
        session: The database session; the row goes with the entry's
            transaction.
        field: Which value it is: one of :data:`FIELDS`.
        value: The value; anything but a non-empty string is kept as it is.
        user_id: The account the value belongs to, if any.

    Returns:
        ``{"personal": <reference>, "hmac_sha256": <hex>}``, or ``value``.
    """
    if not isinstance(value, str) or not value:
        return value
    row = PersonalValue(
        ref=secrets.token_urlsafe(16), key=secrets.token_bytes(32), field=field, value=value
    )
    row.user_id = user_id
    session.add(row)
    return {REF: row.ref, MAC: _mac(row.key, value).hex()}


def apart(
    session: Session, action: str, details: Mapping[str, Any], *, user_id: int | None
) -> dict[str, Any]:
    """An entry's details with the fields :data:`PLACES` names kept apart.

    Args:
        session: The database session.
        action: The entry's action; others are returned as they are.
        details: The details, as the action would record them.
        user_id: The account the values belong to, if any.

    Returns:
        A copy for the audit chain.
    """
    fields = PLACES.get(action, ())
    kept = dict(details)
    for name in fields:
        if name not in kept:
            continue
        value = kept[name]
        if isinstance(value, Mapping) and set(value) == set(_WHEN):
            kept[name] = {when: hide(session, name, value[when], user_id=user_id) for when in _WHEN}
        else:
            kept[name] = hide(session, name, value, user_id=user_id)
    for when in _WHEN:
        inner = kept.get(when)
        if isinstance(inner, Mapping) and any(name in inner for name in fields):
            kept[when] = {
                key: hide(session, key, value, user_id=user_id) if key in fields else value
                for key, value in inner.items()
            }
    return kept


@dataclass(frozen=True)
class _Entry:
    action: str
    details: Mapping[str, Any]


@dataclass(frozen=True)
class Shown:
    """A personal value an entry refers to, as its readers see it.

    Attributes:
        field: Which value it is: one of :data:`FIELDS`.
        when: ``before`` or ``after`` for a change, else empty.
        ref: The reference held in the entry.
        state: ``present``, ``erased`` (the row is gone) or ``altered`` (the
            row no longer holds the value recorded).
        value: The value when present, else ``None``.
    """

    field: str
    when: str
    ref: str
    state: str
    value: str | None


def _marker(value: Any) -> tuple[str, bytes] | None:
    if not isinstance(value, Mapping) or set(value) != {REF, MAC}:
        return None
    ref, mac = value[REF], value[MAC]
    if not isinstance(ref, str) or not isinstance(mac, str):
        return None
    if not _REF_FORM.fullmatch(ref) or not _MAC_FORM.fullmatch(mac):
        return None
    return ref, bytes.fromhex(mac)


def _markers(
    fields: tuple[str, ...], details: Mapping[str, Any]
) -> Iterator[tuple[str, str, str, bytes]]:
    for name in fields:
        value = details.get(name)
        if (found := _marker(value)) is not None:
            yield name, "", *found
        elif isinstance(value, Mapping) and set(value) == set(_WHEN):
            for when in _WHEN:
                if (found := _marker(value[when])) is not None:
                    yield name, when, *found
    for when in _WHEN:
        inner = details.get(when)
        if isinstance(inner, Mapping):
            for name in fields:
                if (found := _marker(inner.get(name))) is not None:
                    yield name, when, *found


def _refs(action: str, details: Mapping[str, Any]) -> list[tuple[str, str, str, bytes]]:
    return list(_markers(PLACES.get(action, ()), details))


def load(session: Session, entries: Iterable[Any]) -> dict[str, PersonalValue | None]:
    """The values that entries refer to, in one query.

    Args:
        session: The database session.
        entries: Audit entries, with ``action`` and ``details``.

    Returns:
        Each reference the entries hold, with its row, or None once erased:
        to give :func:`reveal` as ``rows``.
    """
    refs = {item[2] for entry in entries for item in _refs(entry.action, entry.details)}
    if not refs:
        return {}
    found = session.scalars(select(PersonalValue).where(PersonalValue.ref.in_(refs)))
    rows = {row.ref: row for row in found}
    return {ref: rows.get(ref) for ref in refs}


def reveal(
    session: Session,
    action: str,
    details: Mapping[str, Any],
    rows: Mapping[str, PersonalValue | None] | None = None,
) -> list[Shown]:
    """The personal values an entry refers to, in the order of its action's fields.

    The details themselves stay as stored: their hash is the chain's.

    Args:
        session: The database session.
        action: The entry's action; only those of :data:`PLACES` hold such
            values.
        details: The entry's details.
        rows: What :func:`load` gave, if already read; the references it
            was not asked for are read here.

    Returns:
        One item per reference.
    """
    found = _refs(action, details)
    if not found:
        return []
    rows = dict(rows or {})
    if any(item[2] not in rows for item in found):
        rows.update(load(session, [_Entry(action, details)]))
    shown = []
    for name, when, ref, mac in found:
        row = rows.get(ref)
        if row is None:
            shown.append(Shown(name, when, ref, "erased", None))
        elif not hmac.compare_digest(_mac(row.key, row.value), mac):
            shown.append(Shown(name, when, ref, "altered", None))
        else:
            shown.append(Shown(name, when, ref, "present", row.value))
    return shown
