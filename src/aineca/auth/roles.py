# SPDX-License-Identifier: GPL-3.0-or-later
"""Roles and what each one may do (ADR 0027).

This table is the only place where roles meet permissions: views ask for a
permission, never for a role.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Final

from flask_babel import LazyString
from flask_babel import lazy_gettext as _l

ADMIN: Final = "admin"
CA: Final = "ca"
RA: Final = "ra"
AUDITOR: Final = "auditor"
SUBSCRIBER: Final = "subscriber"
ROLES: Final = (ADMIN, CA, RA, AUDITOR, SUBSCRIBER)

ROLE_LABELS: Final[dict[str, LazyString]] = {
    ADMIN: _l("Administrator"),
    CA: _l("CA administrator"),
    RA: _l("Registration officer"),
    AUDITOR: _l("Auditor"),
    SUBSCRIBER: _l("Subscriber"),
}

ROLE_SUMMARIES: Final[dict[str, LazyString]] = {
    ADMIN: _l("Manages accounts and roles, and the settings of AINECA itself."),
    CA: _l("Manages the certification authorities, their keys and profiles."),
    RA: _l(
        "Checks and approves certificate requests, revokes certificates, and manages "
        "the subscribers' accounts."
    ),
    AUDITOR: _l("Reads and verifies the audit log and the list of accounts, and changes nothing."),
    SUBSCRIBER: _l("Requests certificates and downloads them."),
}

PERMISSIONS: Final[dict[str, frozenset[str]]] = {
    # Accounts
    "users.read": frozenset({ADMIN, AUDITOR}),
    "users.manage": frozenset({ADMIN}),
    # Settings of AINECA itself
    "settings.manage": frozenset({ADMIN}),
    # Audit log
    "audit.read": frozenset({ADMIN, CA, AUDITOR}),
    "audit.verify": frozenset({ADMIN, CA, AUDITOR}),
    "audit.checkpoint": frozenset({ADMIN, CA, AUDITOR}),
    "audit.import": frozenset({ADMIN, CA}),
    # Certification and registration authorities
    "ca.access": frozenset({CA}),
    "ra.access": frozenset({RA}),
    "subscribers.manage": frozenset({RA}),
    # Messages on any request, besides those of its author and officers
    "requests.messages": frozenset({ADMIN}),
    # One's own requests and certificates
    "certificates.own": frozenset({SUBSCRIBER}),
    # The demo job page, in demo mode
    "demo.run": frozenset({ADMIN}),
}


def permissions_of(roles: Iterable[str]) -> frozenset[str]:
    """What the given roles allow, together.

    Args:
        roles: Role names.

    Returns:
        The permission names.
    """
    held = set(roles)
    return frozenset(name for name, allowed in PERMISSIONS.items() if allowed & held)
