# SPDX-License-Identifier: GPL-3.0-or-later
"""Starting points for new profiles (ADR 0020).

A template only fills the form in: the profile made from it keeps no link.
"""

from __future__ import annotations

from collections.abc import Collection
from typing import Any, Final

_OPTIONAL: Final = {"rule": "optional", "value": ""}
_REQUIRED: Final = {"rule": "required", "value": ""}

TEMPLATES: Final[dict[str, dict[str, Any]]] = {
    "tls-server": {
        "key_usage": ["digital_signature"],
        "extended_key_usage": ["server_auth"],
        "subject": {"CN": _OPTIONAL},
        "san": {"dns": "required", "ip": "optional"},
        "max_days": 397,
        "default_days": 90,
    },
    "tls-client": {
        "key_usage": ["digital_signature"],
        "extended_key_usage": ["client_auth"],
        "subject": {"CN": _REQUIRED, "O": _OPTIONAL},
        "san": {"dns": "optional", "email": "optional", "uri": "optional"},
        "max_days": 397,
        "default_days": 365,
    },
    "email": {
        # An RSA key decrypts and an EC key agrees on a key: e-mail is encrypted too.
        "key_usage": ["digital_signature", "key_encipherment", "key_agreement"],
        "extended_key_usage": ["email_protection"],
        "subject": {"CN": _REQUIRED, "O": _OPTIONAL},
        "san": {"email": "required"},
        "max_days": 730,
        "default_days": 365,
    },
    "code-signing": {
        "key_usage": ["digital_signature"],
        "extended_key_usage": ["code_signing"],
        "subject": {"CN": _REQUIRED, "O": _REQUIRED},
        "san": {},
        "max_days": 397,
        "default_days": 365,
    },
}


def content(name: str, hierarchies: Collection[str] = ("classical",)) -> dict[str, Any]:
    """A template's content, for the hierarchies that can issue.

    Args:
        name: The template.
        hierarchies: ``classical``, ``ml-dsa`` or both.

    Returns:
        The content, without a title or an issuing CA.

    Raises:
        KeyError: If there is no such template.
    """
    template = TEMPLATES[name]
    key_types = []
    if "classical" in hierarchies:
        key_types += ["ec-p384", "ec-p521", "rsa-3072", "rsa-4096"]
    if "ml-dsa" in hierarchies:
        key_types += ["ml-dsa-65", "ml-dsa-87"]
    return {"title": "", "description": "", **template, "key_types": key_types}
