# SPDX-License-Identifier: GPL-3.0-or-later
"""Names shown for hierarchies, key types, usages and profile problems."""

from __future__ import annotations

from typing import Final

from flask_babel import LazyString
from flask_babel import lazy_gettext as _l

from aineca.profiles import MAX_DAYS

HIERARCHY_LABELS: Final[dict[str, LazyString]] = {
    "classical": _l("Classical hierarchy"),
    "ml-dsa": _l("Post-quantum hierarchy"),
}
KEY_TYPE_LABELS: Final[dict[str, str]] = {
    "ec-p384": "EC P-384",
    "ec-p521": "EC P-521",
    "rsa-3072": "RSA 3072",
    "rsa-4096": "RSA 4096",
    "ml-dsa-44": "ML-DSA-44",
    "ml-dsa-65": "ML-DSA-65",
    "ml-dsa-87": "ML-DSA-87",
    "ec-p256": "EC P-256",
    "rsa-2048": "RSA 2048",
}
KEY_USAGE_LABELS: Final[dict[str, LazyString]] = {
    "digital_signature": _l("Digital signature"),
    "content_commitment": _l("Content commitment (non-repudiation)"),
    "key_encipherment": _l("Key encipherment (RSA keys only)"),
    "key_agreement": _l("Key agreement (EC keys only)"),
}
PURPOSE_LABELS: Final[dict[str, LazyString]] = {
    "server_auth": _l("TLS server"),
    "client_auth": _l("TLS client"),
    "email_protection": _l("E-mail protection (S/MIME)"),
    "code_signing": _l("Code signing"),
}
SUBJECT_LABELS: Final[dict[str, LazyString]] = {
    "CN": _l("Common name (CN)"),
    "O": _l("Organisation (O)"),
    "OU": _l("Organisational unit (OU)"),
    "L": _l("Locality (L)"),
    "ST": _l("State or province (ST)"),
    "C": _l("Country (C)"),
}
SAN_LABELS: Final[dict[str, LazyString]] = {
    "dns": _l("DNS names"),
    "ip": _l("IP addresses"),
    "email": _l("E-mail addresses"),
    "uri": _l("URIs"),
}
RULE_LABELS: Final[dict[str, LazyString]] = {
    "forbidden": _l("Not allowed"),
    "optional": _l("Optional"),
    "required": _l("Required"),
    "fixed": _l("Fixed value"),
}
TEMPLATE_LABELS: Final[dict[str, tuple[LazyString, LazyString]]] = {
    "tls-server": (_l("TLS server"), _l("Web servers and other services reached over TLS.")),
    "tls-client": (
        _l("TLS client"),
        _l("People, devices or programs that prove who they are to a server."),
    ),
    "email": (_l("E-mail (S/MIME)"), _l("Signing and encrypting e-mail.")),
    "code-signing": (_l("Code signing"), _l("Signing programs and scripts.")),
}
PROBLEM_LABELS: Final[dict[str, LazyString]] = {
    "name": _l(
        "A name has 1 to 64 lower-case letters, digits, dots, dashes or underscores, "
        "and starts with a letter or a digit."
    ),
    "exists": _l("This name is taken."),
    "title": _l("Give the profile a title."),
    "too-long": _l("This text is too long."),
    "unknown": _l("This value is unknown or not allowed."),
    "key-types": _l("Allow at least one key type."),
    "legacy-reason": _l("Say why keys below the crypto floor are needed."),
    "authority": _l("This CA does not exist in this hierarchy."),
    "authority-root": _l("A root only certifies CAs: choose a subordinate CA."),
    "authority-expired": _l("This CA has expired."),
    "authority-unused": _l("No key type allowed belongs to this hierarchy: choose no CA for it."),
    "key-usage": _l(
        "Each key type allowed needs a usage that suits it. Digital signature suits them all."
    ),
    "purpose": _l("Choose at least one purpose."),
    "signature-needed": _l("This purpose needs the digital signature usage."),
    "server-san": _l("A server certificate needs DNS names or IP addresses."),
    "email-san": _l("An e-mail certificate needs e-mail addresses."),
    "fixed-value": _l("Give the fixed value."),
    "country": _l("A country is two capital letters, such as FR."),
    "no-identity": _l("Allow at least one subject field or alternative name."),
    "domain": _l("Write one domain per line, such as example.org, 100 at most."),
    "days": _l("Choose from 1 to %(days)s days.", days=MAX_DAYS),
    "default-days": _l("Choose from 1 day to the longest validity."),
}
